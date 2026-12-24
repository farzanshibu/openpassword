/**
 * The extension's half of the desktop app's protocol for unlocking browsers (apps/desktop/src/shared/browser-bridge.ts
 * explains it; its tests run both halves against each other). No extension APIs here.
 */
import { fromB64, randomBytes, toB64Url } from "@openpassword/core";

export const HOST_NAME = "org.openpassword.desktop";
export const BRIDGE_PROTOCOL = 1;

export type BridgeRefusal = "disabled" | "locked" | "account" | "unidentified" | "changed" | "unknown" | "busy" | "throttled" | "denied" | "unsupported" | "invalid" | "revoked";
export type BridgeReply =
  | { op: "hello"; challenge: string }
  | { op: "nonce"; nonce: string }
  | { op: "paired"; browser: string }
  | { op: "key"; eph: string; iv: string; data: string; grant: string }
  | { op: "ok" }
  | { op: "lock" }
  | { op: "refused"; code: BridgeRefusal };

const text = (s: string) => new TextEncoder().encode(s);
const sha256 = async (...parts: string[]) => new Uint8Array(await crypto.subtle.digest("SHA-256", text(parts.join("\n"))));
const raw = async (key: CryptoKey) => toB64Url(new Uint8Array(await crypto.subtle.exportKey("raw", key)));

/** This browser's own key: made here, can't be exported, and the app only ever learns the public half. */
export const newBrowserKey = () => crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, false, ["sign", "verify"]) as Promise<CryptoKeyPair>;

async function sign(key: CryptoKey, message: string): Promise<string> {
  return toB64Url(new Uint8Array(await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, key, text(message))));
}

/** Starting to connect: the commitment to send first, then what to reveal once the app sent its nonce, and the code. */
export async function startPairing(pair: CryptoKeyPair) {
  const key = await raw(pair.publicKey);
  const nonce = toB64Url(randomBytes(32));
  return {
    commit: toB64Url(await sha256("opw-browser-commit v1", key, nonce)),
    reveal: { key, nonce },
    async code(challenge: string, appNonce: string): Promise<string> {
      const h = await sha256("opw-browser-pair v1", challenge, key, nonce, appNonce);
      const s = String(new DataView(h.buffer).getUint32(0) % 1_000_000).padStart(6, "0");
      return `${s.slice(0, 3)} ${s.slice(3)}`;
    },
  };
}

/** A signed request for an account's key, and opening the answer: only this request's own key can. */
export async function unlockRequest(pair: CryptoKeyPair, challenge: string, browser: string, server: string, userId: string) {
  const eph = (await crypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, false, ["deriveBits"])) as CryptoKeyPair;
  const pub = await raw(eph.publicKey);
  const sig = await sign(pair.privateKey, ["opw-browser-unlock v1", challenge, server, userId, pub].join("\n"));
  return {
    request: { op: "unlock" as const, browser, server, userId, eph: pub, sig },
    async open(r: { eph: string; iv: string; data: string }): Promise<Uint8Array<ArrayBuffer>> {
      const theirs = await crypto.subtle.importKey("raw", fromB64(r.eph), { name: "ECDH", namedCurve: "P-256" }, false, []);
      const shared = await crypto.subtle.importKey("raw", await crypto.subtle.deriveBits({ name: "ECDH", public: theirs }, eph.privateKey, 256), "HKDF", false, ["deriveKey"]);
      const info = text(["opw-browser-key v1", browser, server, userId].join("\n"));
      const key = await crypto.subtle.deriveKey({ name: "HKDF", hash: "SHA-256", salt: fromB64(challenge), info }, shared, { name: "AES-GCM", length: 256 }, false, ["decrypt"]);
      return new Uint8Array(await crypto.subtle.decrypt({ name: "AES-GCM", iv: fromB64(r.iv) }, key, fromB64(r.data)));
    },
  };
}

export const resumeRequest = async (pair: CryptoKeyPair, challenge: string, browser: string, grant: string) => ({
  op: "resume" as const,
  browser,
  grant,
  sig: await sign(pair.privateKey, ["opw-browser-resume v1", challenge, grant].join("\n")),
});
