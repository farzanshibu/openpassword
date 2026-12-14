"use client";
import { fromB64, toB64Url, type AuthenticationResponseJSON, type CreationOptionsJSON, type PasskeyCeremony, type PrfExtensionJSON, type RegistrationResponseJSON, type RequestOptionsJSON } from "@openpassword/core";

/** Browser side of WebAuthn: options JSON → navigator.credentials → response JSON (WebAuthn L3 shapes). */

export const webauthnSupported = () => typeof window !== "undefined" && !!window.PublicKeyCredential && !!navigator.credentials;

const buf = (s: string) => fromB64(s).buffer as ArrayBuffer;
const b64 = (b: ArrayBuffer | null | undefined) => (b ? toB64Url(new Uint8Array(b)) : null);

/** Error from the browser's WebAuthn UI, turned into something people can act on. */
export class WebAuthnUserError extends Error {}

function friendly(e: unknown, action: "add" | "use"): never {
  const name = e instanceof DOMException ? e.name : "";
  if (name === "NotAllowedError" || name === "AbortError") throw new WebAuthnUserError(action === "add" ? "The security key wasn't added (cancelled or timed out)." : "The security key wasn't used (cancelled or timed out).");
  if (name === "InvalidStateError") throw new WebAuthnUserError("This security key is already registered with your account.");
  if (name === "SecurityError") throw new WebAuthnUserError("Security keys need this page to be opened at the server's own address over HTTPS.");
  if (name === "NotSupportedError") throw new WebAuthnUserError("This browser or security key doesn't support the needed algorithms.");
  throw new WebAuthnUserError(e instanceof Error ? e.message : "The security key didn't respond.");
}

/** The PRF input as the browser wants it. */
const extensionInputs = (x: PrfExtensionJSON | undefined) => (x?.prf?.eval ? ({ prf: { eval: { first: buf(x.prf.eval.first) } } } as AuthenticationExtensionsClientInputs) : undefined);

type PrfOutput = { enabled?: boolean; results?: { first?: ArrayBuffer | ArrayBufferView } };
function prfOf(cred: PublicKeyCredential): PrfOutput | undefined {
  return (cred.getClientExtensionResults() as { prf?: PrfOutput }).prf;
}
const bytes = (v: ArrayBuffer | ArrayBufferView | undefined) => (v ? new Uint8Array(ArrayBuffer.isView(v) ? v.buffer.slice(v.byteOffset, v.byteOffset + v.byteLength) : v.slice(0)) : null);

export async function createCredential(o: CreationOptionsJSON): Promise<RegistrationResponseJSON> {
  return (await create(o)).response;
}

/** navigator.credentials.create(); PRF outputs stay out of the JSON response. */
async function create(o: CreationOptionsJSON): Promise<{ response: RegistrationResponseJSON; prf: PrfOutput | undefined }> {
  if (!webauthnSupported()) throw new WebAuthnUserError("This browser doesn't support security keys.");
  let cred: PublicKeyCredential;
  try {
    cred = (await navigator.credentials.create({
      publicKey: {
        ...o,
        challenge: buf(o.challenge),
        user: { ...o.user, id: buf(o.user.id) },
        excludeCredentials: o.excludeCredentials.map((c) => ({ type: c.type, id: buf(c.id), transports: c.transports as AuthenticatorTransport[] | undefined })),
        extensions: extensionInputs(o.extensions),
      },
    })) as PublicKeyCredential;
  } catch (e) {
    friendly(e, "add");
  }
  const r = cred.response as AuthenticatorAttestationResponse;
  const response: RegistrationResponseJSON = {
    id: cred.id,
    rawId: b64(cred.rawId)!,
    type: "public-key",
    response: { clientDataJSON: b64(r.clientDataJSON)!, attestationObject: b64(r.attestationObject)!, transports: typeof r.getTransports === "function" ? r.getTransports() : [] },
    authenticatorAttachment: (cred as PublicKeyCredential & { authenticatorAttachment?: string | null }).authenticatorAttachment ?? null,
    clientExtensionResults: {},
  };
  return { response, prf: prfOf(cred) };
}

export async function getAssertion(o: RequestOptionsJSON): Promise<AuthenticationResponseJSON> {
  return (await get(o)).response;
}

async function get(o: RequestOptionsJSON): Promise<{ response: AuthenticationResponseJSON; prf: PrfOutput | undefined }> {
  if (!webauthnSupported()) throw new WebAuthnUserError("This browser doesn't support security keys.");
  let cred: PublicKeyCredential;
  try {
    cred = (await navigator.credentials.get({
      publicKey: {
        ...o,
        challenge: buf(o.challenge),
        allowCredentials: o.allowCredentials.map((c) => ({ type: c.type, id: buf(c.id), transports: c.transports as AuthenticatorTransport[] | undefined })),
        extensions: extensionInputs(o.extensions),
      },
    })) as PublicKeyCredential;
  } catch (e) {
    friendly(e, "use");
  }
  const r = cred.response as AuthenticatorAssertionResponse;
  const response: AuthenticationResponseJSON = {
    id: cred.id,
    rawId: b64(cred.rawId)!,
    type: "public-key",
    response: { clientDataJSON: b64(r.clientDataJSON)!, authenticatorData: b64(r.authenticatorData)!, signature: b64(r.signature)!, userHandle: b64(r.userHandle) },
    clientExtensionResults: {},
  };
  return { response, prf: prfOf(cred) };
}

// ───────────────────────────── account passkeys (with PRF) ─────────────────────────────

/**
 * Makes a discoverable credential and evaluates its PRF. Many authenticators only say "PRF enabled" at creation and
 * produce the output at the first use, so then there's a second prompt. `prf` is null when it can't do PRF at all.
 */
export async function createPasskey(o: CreationOptionsJSON): Promise<PasskeyCeremony<RegistrationResponseJSON>> {
  const { response, prf } = await create(o);
  let out = bytes(prf?.results?.first);
  if (!out && prf?.enabled !== false) {
    const again = await get({
      challenge: toB64Url(crypto.getRandomValues(new Uint8Array(32))), // only the PRF output is used
      rpId: o.rp.id,
      timeout: o.timeout,
      allowCredentials: [{ type: "public-key", id: response.id, transports: response.response.transports }],
      userVerification: "required",
      extensions: o.extensions,
    });
    out = bytes(again.prf?.results?.first);
  }
  if (!out) {
    // tell the passkey provider to drop the credential it just made, where the browser can
    const signal = (PublicKeyCredential as unknown as { signalUnknownCredential?: (o: { rpId: string; credentialId: string }) => Promise<void> }).signalUnknownCredential;
    void signal?.call(PublicKeyCredential, { rpId: o.rp.id, credentialId: response.id }).catch(() => {});
  }
  return { credential: response, prf: out };
}

export async function getPasskey(o: RequestOptionsJSON): Promise<PasskeyCeremony<AuthenticationResponseJSON>> {
  const { response, prf } = await get(o);
  return { credential: response, prf: bytes(prf?.results?.first) };
}
