/**
 * Runs in the page's MAIN world at document_start (top-level frames only). Wraps
 * navigator.credentials.create/get for `publicKey` requests and relays them to the OpenPassword content
 * script, which asks the person and talks to the background. Anything OpenPassword doesn't handle (or the
 * person declines, or "Use another device") goes to the browser's own implementation.
 *
 * Messages cross worlds as JSON strings in CustomEvents: "opw:req" (page → extension), "opw:res" (back).
 * Nothing here is secret: results go to this page anyway, and the background takes the page origin from
 * Chrome, not from these messages.
 */
import type { CreateOptionsJSON, CredentialJSON, GetOptionsJSON } from "../shared/messages.ts";
import { PrfError, extensionResults, prfOptions } from "../shared/prf.ts";

type Reply =
  | { id: string; action: "ack" }
  | { id: string; action: "pending" }
  | { id: string; action: "fallback" }
  | { id: string; action: "credential"; credential: CredentialJSON }
  | { id: string; action: "error"; name: string; message: string };

(() => {
  // Safari may run this file in the isolated world (no MAIN-world content scripts there): then it puts
  // itself into the page as a web-accessible script instead (inpage.js is web-accessible only in the Safari build)
  const ext = (globalThis as { chrome?: typeof chrome; browser?: typeof chrome }).chrome ?? (globalThis as { browser?: typeof chrome }).browser;
  if (typeof ext?.runtime?.id === "string") {
    if (window.top !== window) return;
    try {
      const s = document.createElement("script");
      s.src = ext.runtime.getURL("inpage.js");
      s.async = false;
      s.addEventListener("load", () => s.remove());
      (document.head ?? document.documentElement).append(s);
    } catch {
      /* a page that doesn't allow it: the browser's own passkeys only */
    }
    return;
  }
  const w = window as unknown as { __opwWebAuthn?: boolean };
  if (window.top !== window || w.__opwWebAuthn) return;
  if (typeof PublicKeyCredential === "undefined" || typeof CredentialsContainer === "undefined" || !navigator.credentials) return;
  w.__opwWebAuthn = true;

  const proto = CredentialsContainer.prototype;
  const nativeCreate = proto.create;
  const nativeGet = proto.get;
  const ACK_TIMEOUT = 2000;

  // ───────────── base64url ─────────────
  const toBuf = (s: string): ArrayBuffer => {
    const bin = atob(s.replace(/-/g, "+").replace(/_/g, "/"));
    const b = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) b[i] = bin.charCodeAt(i);
    return b.buffer;
  };
  const fromBuf = (src: BufferSource): string => {
    const u8 = src instanceof ArrayBuffer ? new Uint8Array(src) : new Uint8Array(src.buffer, src.byteOffset, src.byteLength);
    let s = "";
    for (let i = 0; i < u8.length; i++) s += String.fromCharCode(u8[i]);
    return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  };

  // ───────────── channel ─────────────
  const listeners = new Map<string, (r: Reply) => void>();
  document.addEventListener("opw:res", (e) => {
    let r: Reply;
    try {
      r = JSON.parse((e as CustomEvent<string>).detail);
    } catch {
      return;
    }
    listeners.get(r?.id)?.(r);
  });
  let seq = 0;
  const newId = () => `${Date.now().toString(36)}.${++seq}.${Math.random().toString(36).slice(2, 8)}`;
  const post = (msg: Record<string, unknown>) => document.dispatchEvent(new CustomEvent("opw:req", { detail: JSON.stringify(msg) }));

  const abortError = (signal?: AbortSignal | null) => signal?.reason ?? new DOMException("The operation was aborted.", "AbortError");
  const notAllowed = () => new DOMException("The operation either timed out or was not allowed.", "NotAllowedError");

  /** the browser may not know the PRF extension (and ignore it), so its errors are made here */
  const prfFailure = (e: PrfError) => (e.name === "TypeError" ? new TypeError(e.message) : new DOMException(e.message, e.name));

  /** One request/response with the extension. Resolves "fallback" if the extension doesn't answer. */
  function request(msg: Record<string, unknown>, signal?: AbortSignal | null, timeout?: number): Promise<Exclude<Reply, { action: "ack" | "pending" }>> {
    const id = newId();
    return new Promise((resolve, reject) => {
      const ms = Math.min(600_000, Math.max(60_000, timeout || 300_000));
      const finish = () => {
        listeners.delete(id);
        signal?.removeEventListener("abort", onAbort);
        clearTimeout(ackTimer);
        clearTimeout(timer);
      };
      const onAbort = () => {
        finish();
        post({ id, op: "abort" });
        reject(abortError(signal));
      };
      const ackTimer = setTimeout(() => {
        finish();
        resolve({ id, action: "fallback" });
      }, ACK_TIMEOUT);
      const timer = setTimeout(() => {
        finish();
        post({ id, op: "abort" });
        reject(notAllowed());
      }, ms);
      signal?.addEventListener("abort", onAbort, { once: true });
      listeners.set(id, (r) => {
        if (r.action === "ack" || r.action === "pending") return clearTimeout(ackTimer);
        finish();
        resolve(r);
      });
      post({ ...msg, id });
    });
  }

  // ───────────── options → JSON ─────────────
  function createJSON(pk: PublicKeyCredentialCreationOptions): CreateOptionsJSON {
    const ext = pk.extensions as { credProps?: boolean; prf?: unknown } | undefined;
    const prf = prfOptions(ext?.prf, null, fromBuf);
    return {
      rp: { id: pk.rp.id, name: pk.rp.name },
      user: { id: fromBuf(pk.user.id), name: String(pk.user.name ?? ""), displayName: String(pk.user.displayName ?? "") },
      challenge: fromBuf(pk.challenge),
      pubKeyCredParams: Array.from(pk.pubKeyCredParams ?? [], (p) => ({ type: p.type, alg: p.alg })),
      timeout: pk.timeout,
      excludeCredentials: Array.from(pk.excludeCredentials ?? [], (c) => ({ id: fromBuf(c.id), type: c.type, transports: c.transports ? [...c.transports] : undefined })),
      authenticatorSelection: pk.authenticatorSelection ? { ...pk.authenticatorSelection } : undefined,
      attestation: pk.attestation,
      extensions: { credProps: !!ext?.credProps, ...(prf ? { prf } : {}) },
    };
  }

  function getJSON(pk: PublicKeyCredentialRequestOptions): GetOptionsJSON {
    const allowCredentials = Array.from(pk.allowCredentials ?? [], (c) => ({ id: fromBuf(c.id), type: c.type, transports: c.transports ? [...c.transports] : undefined }));
    const prf = prfOptions((pk.extensions as { prf?: unknown } | undefined)?.prf, allowCredentials.map((c) => c.id), fromBuf);
    return {
      challenge: fromBuf(pk.challenge),
      rpId: pk.rpId,
      allowCredentials,
      userVerification: pk.userVerification,
      timeout: pk.timeout,
      ...(prf ? { extensions: { prf } } : {}),
    };
  }

  // ───────────── JSON → PublicKeyCredential-like object ─────────────
  const protoOf = (name: string) => (window as unknown as Record<string, { prototype: object } | undefined>)[name]?.prototype ?? Object.prototype;

  function makeCredential(j: CredentialJSON, kind: "create" | "get"): PublicKeyCredential {
    const r = j.response;
    const clientDataJSON = toBuf(r.clientDataJSON);
    const authenticatorData = toBuf(r.authenticatorData);
    const val = (value: unknown) => ({ value, enumerable: true });
    const fn = (value: unknown) => ({ value });
    let response: AuthenticatorResponse;
    if (kind === "create") {
      const attestationObject = toBuf(r.attestationObject!);
      const publicKey = r.publicKey ? toBuf(r.publicKey) : null;
      const transports = r.transports ?? [];
      response = Object.create(protoOf("AuthenticatorAttestationResponse"), {
        clientDataJSON: val(clientDataJSON),
        attestationObject: val(attestationObject),
        getTransports: fn(() => [...transports]),
        getAuthenticatorData: fn(() => authenticatorData),
        getPublicKey: fn(() => publicKey),
        getPublicKeyAlgorithm: fn(() => r.publicKeyAlgorithm ?? -7),
        toJSON: fn(() => ({ ...r, transports: [...transports] })),
      });
    } else {
      response = Object.create(protoOf("AuthenticatorAssertionResponse"), {
        clientDataJSON: val(clientDataJSON),
        authenticatorData: val(authenticatorData),
        signature: val(toBuf(r.signature!)),
        userHandle: val(r.userHandle ? toBuf(r.userHandle) : null),
        toJSON: fn(() => ({ ...r })),
      });
    }
    const ext = j.clientExtensionResults ?? {};
    return Object.create(PublicKeyCredential.prototype, {
      id: val(j.id),
      rawId: val(toBuf(j.rawId)),
      type: val("public-key"),
      authenticatorAttachment: val("platform"),
      response: val(response),
      getClientExtensionResults: fn(() => extensionResults(ext, toBuf)),
      toJSON: fn(() => JSON.parse(JSON.stringify(j))),
    });
  }

  // ───────────── navigator.credentials.create ─────────────
  async function create(this: CredentialsContainer, options?: CredentialCreationOptions): Promise<Credential | null> {
    const native = () => nativeCreate.call(this, options);
    const pk = options?.publicKey;
    if (!pk || (options as { mediation?: string }).mediation === "conditional") return native();
    if (options.signal?.aborted) throw abortError(options.signal);
    let json: CreateOptionsJSON;
    try {
      json = createJSON(pk);
    } catch (e) {
      if (e instanceof PrfError) throw prfFailure(e);
      return native(); // let the browser report malformed options
    }
    const r = await request({ op: "create", options: json }, options.signal, pk.timeout);
    if (r.action === "fallback") return native();
    if (r.action === "error") throw new DOMException(r.message, r.name);
    return makeCredential(r.credential, "create");
  }

  // ───────────── navigator.credentials.get ─────────────
  async function get(this: CredentialsContainer, options?: CredentialRequestOptions): Promise<Credential | null> {
    const native = () => nativeGet.call(this, options);
    const pk = options?.publicKey;
    if (!pk) return native();
    if (options.signal?.aborted) throw abortError(options.signal);
    let json: GetOptionsJSON;
    try {
      json = getJSON(pk);
    } catch (e) {
      if (e instanceof PrfError) throw prfFailure(e);
      return native();
    }
    if (options.mediation === "conditional") return conditionalGet(this, options, json);
    const r = await request({ op: "get", options: json, conditional: false }, options.signal, pk.timeout);
    if (r.action === "fallback") return native();
    if (r.action === "error") throw new DOMException(r.message, r.name);
    return makeCredential(r.credential, "get");
  }

  /**
   * Conditional mediation (passkey autofill): OpenPassword offers its passkeys in its inline menu while the
   * browser's own conditional UI keeps running for passkeys stored elsewhere. Whichever is picked first wins.
   */
  function conditionalGet(self: CredentialsContainer, options: CredentialRequestOptions, json: GetOptionsJSON): Promise<Credential | null> {
    return new Promise((resolve, reject) => {
      const id = newId();
      const pageSignal = options.signal;
      const ac = new AbortController();
      let settled = false;
      let ext: "unknown" | "waiting" | "done" = "unknown";
      let nativeFailure: { err: unknown } | null = null;
      const settle = (fn: () => void) => {
        if (settled) return;
        settled = true;
        listeners.delete(id);
        pageSignal?.removeEventListener("abort", onAbort);
        fn();
      };
      const onAbort = () =>
        settle(() => {
          ac.abort(abortError(pageSignal));
          post({ id, op: "abort" });
          reject(abortError(pageSignal));
        });
      pageSignal?.addEventListener("abort", onAbort, { once: true });
      const extDone = () => {
        ext = "done";
        if (nativeFailure) settle(() => reject(nativeFailure!.err));
      };
      const ackTimer = setTimeout(extDone, ACK_TIMEOUT);
      listeners.set(id, (r) => {
        clearTimeout(ackTimer);
        if (r.action === "ack") return;
        if (r.action === "pending") {
          ext = "waiting";
          return;
        }
        if (r.action === "credential")
          return settle(() => {
            ac.abort(new DOMException("A passkey from OpenPassword was used.", "AbortError"));
            resolve(makeCredential(r.credential, "get"));
          });
        if (r.action === "error" && ext === "waiting")
          return settle(() => {
            ac.abort(new DOMException(r.message, r.name)); // don't leave the browser's request running
            reject(new DOMException(r.message, r.name));
          });
        extDone();
      });
      nativeGet.call(self, { ...options, signal: ac.signal }).then(
        (cred) =>
          settle(() => {
            post({ id, op: "abort" });
            resolve(cred);
          }),
        (err) => {
          if (settled) return;
          nativeFailure = { err };
          if (ext === "done") settle(() => reject(err));
        },
      );
      post({ id, op: "get", options: json, conditional: true });
    });
  }

  const define = (obj: object, name: string, value: unknown) =>
    Object.defineProperty(obj, name, { value, writable: true, configurable: true, enumerable: true });

  // keep the method names the page sees
  define(proto, "create", { create }.create);
  define(proto, "get", { get }.get);

  // ───────────── capability checks ─────────────
  const PKC = PublicKeyCredential as unknown as Record<string, unknown>;
  define(PKC, "isUserVerifyingPlatformAuthenticatorAvailable", async function isUserVerifyingPlatformAuthenticatorAvailable() {
    return true; // OpenPassword is a user-verifying platform authenticator (vault unlock)
  });
  define(PKC, "isConditionalMediationAvailable", async function isConditionalMediationAvailable() {
    return true;
  });
  const nativeCaps = PKC.getClientCapabilities as (() => Promise<Record<string, boolean>>) | undefined;
  if (typeof nativeCaps === "function") {
    define(PKC, "getClientCapabilities", async function getClientCapabilities() {
      let caps: Record<string, boolean> = {};
      try {
        caps = await nativeCaps.call(PublicKeyCredential);
      } catch {
        /* keep defaults */
      }
      return { ...caps, conditionalGet: true, passkeyPlatformAuthenticator: true, userVerifyingPlatformAuthenticator: true, "extension:prf": true, "extension:credProps": true };
    });
  }
})();
