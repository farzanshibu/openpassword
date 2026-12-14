/**
 * Public-key encryption of keys: the hybrid KEM X-Wing (X25519 + ML-KEM-768, draft-connolly-cfrg-xwing-kem, from
 * @noble/post-quantum) used as KEM + HKDF-SHA256 + AES-256-GCM. A recorded wrap stays secret unless both X25519 and
 * ML-KEM-768 are broken. There is no other public-key encryption in the protocol (and no fallback to one).
 *
 * Wrapped key (base64):   0x01 ‖ ct_KEM (1120) ‖ iv (12) ‖ AES-256-GCM(kek, key) (32 + 16)
 *   (ct_KEM, ss) = X-Wing.Encapsulate(recipient)
 *   info         = "OPW-XWING-WRAP-v1:" ‖ purpose
 *   kek          = HKDF-SHA256(ikm = ss, salt = SHA-256(ct_KEM ‖ recipient public key), info)
 *   AAD          = info
 * So the recipient's public key and the ciphertext are bound in, and a wrap made for one purpose doesn't open as
 * another. Like any public-key encryption it says nothing about who made the wrap.
 *
 * Public keys travel as {kty:"AKP", alg:"X-Wing", pub}; private keys are the 32-byte X-Wing seed, stored only
 * encrypted. X-Wing keys are not WebCrypto keys: `publicKeyHandle` / `privateKeyHandle` give opaque objects with
 * CryptoKey's shape (so the protocol's signatures don't depend on the algorithm) whose bytes live in a WeakMap: they
 * can't be read off the object, and a copy (structured clone, JSON) doesn't work.
 */
import { ml_kem768_x25519 as xwing } from "@noble/post-quantum/hybrid.js";
import { concatBytes, fromB64, toB64, toB64Url, utf8 } from "./encoding.ts";

export const XWING_SIZES = { seed: 32, publicKey: 1216, cipherText: 1120, sharedSecret: 32 } as const;

const WRAP_VERSION = 1;
const WRAP_INFO = "OPW-XWING-WRAP-v1:";
const IV_LENGTH = 12;
const TAG_LENGTH = 16;
/** version, KEM ciphertext, nonce, a 32-byte key and its tag */
const WRAPPED_KEY_LENGTH = 1 + XWING_SIZES.cipherText + IV_LENGTH + 32 + TAG_LENGTH;
const PUB_CHARS = Math.ceil((XWING_SIZES.publicKey * 4) / 3);

/** A vault, group or recovery holder key; or raw account key material. */
export type WrapPurpose = "key" | "account-key";

export interface PublicKeyJwk extends JsonWebKey {
  kty: "AKP";
  alg: "X-Wing";
  /** base64url X-Wing public key (1216 bytes) */
  pub: string;
}

const subtle = () => {
  const s = globalThis.crypto?.subtle;
  if (!s) throw new Error("WebCrypto (crypto.subtle) is not available in this environment");
  return s;
};

const random = (n: number): Uint8Array<ArrayBuffer> => globalThis.crypto.getRandomValues(new Uint8Array(n));

// ───────────────────────────── X-Wing ─────────────────────────────

export function xwingPublicKey(seed: Uint8Array): Uint8Array<ArrayBuffer> {
  if (seed.length !== XWING_SIZES.seed) throw new Error("Invalid private key");
  return new Uint8Array(xwing.getPublicKey(seed));
}

/** `eseed` (64 bytes) only for test vectors; leave it out to use fresh randomness. */
export function xwingEncapsulate(publicKey: Uint8Array, eseed?: Uint8Array): { cipherText: Uint8Array<ArrayBuffer>; sharedSecret: Uint8Array<ArrayBuffer> } {
  const r = xwing.encapsulate(publicKey, eseed);
  return { cipherText: new Uint8Array(r.cipherText), sharedSecret: new Uint8Array(r.sharedSecret) };
}

export function xwingDecapsulate(cipherText: Uint8Array, seed: Uint8Array): Uint8Array<ArrayBuffer> {
  return new Uint8Array(xwing.decapsulate(cipherText, seed));
}

// ───────────────────────────── public keys ─────────────────────────────

/** The raw public key of a JWK; throws unless it is an X-Wing public key. */
export function publicKeyBytes(jwk: Pick<PublicKeyJwk, "pub"> & { kty?: string; alg?: string }): Uint8Array<ArrayBuffer> {
  const ok = jwk && jwk.kty === "AKP" && jwk.alg === "X-Wing" && typeof jwk.pub === "string" && jwk.pub.length === PUB_CHARS && /^[A-Za-z0-9_-]+$/.test(jwk.pub);
  if (!ok) throw new Error("Not an X-Wing public key");
  const raw = fromB64(jwk.pub);
  if (raw.length !== XWING_SIZES.publicKey) throw new Error("Not an X-Wing public key");
  return raw;
}

export const publicKeyJwkOf = (publicKey: Uint8Array): PublicKeyJwk => ({ kty: "AKP", alg: "X-Wing", pub: toB64Url(publicKey) });

/** Full validation of an untrusted public key, including FIPS 203's encapsulation-key check (for servers). */
export function isPublicKeyJwk(value: unknown): value is PublicKeyJwk {
  try {
    const jwk = value as PublicKeyJwk & { priv?: unknown };
    if (!jwk || typeof jwk !== "object" || jwk.priv !== undefined) return false;
    xwing.encapsulate(publicKeyBytes(jwk));
    return true;
  } catch {
    return false;
  }
}

/** Does this look like a key wrapped with `kemWrap`? (Format only: only the recipient can open it.) */
export function isWrappedKey(value: unknown): value is string {
  if (typeof value !== "string" || value.length !== Math.ceil(WRAPPED_KEY_LENGTH / 3) * 4 || !/^[A-Za-z0-9+/]+={0,2}$/.test(value)) return false;
  const raw = fromB64(value);
  return raw.length === WRAPPED_KEY_LENGTH && raw[0] === WRAP_VERSION;
}

// ───────────────────────────── opaque key handles ─────────────────────────────

const publicKeys = new WeakMap<CryptoKey, Uint8Array<ArrayBuffer>>();
const privateKeys = new WeakMap<CryptoKey, { seed: Uint8Array<ArrayBuffer>; publicKey: Uint8Array<ArrayBuffer> }>();

function handle(type: "public" | "private"): CryptoKey {
  return Object.freeze({
    type,
    extractable: false,
    algorithm: Object.freeze({ name: "X-Wing" }),
    usages: Object.freeze([type === "public" ? "encrypt" : "decrypt"]),
  }) as unknown as CryptoKey;
}

export function publicKeyHandle(publicKey: Uint8Array<ArrayBuffer>): CryptoKey {
  if (publicKey.length !== XWING_SIZES.publicKey) throw new Error("Not an X-Wing public key");
  const h = handle("public");
  publicKeys.set(h, publicKey.slice());
  return h;
}

export function privateKeyHandle(seed: Uint8Array<ArrayBuffer>): CryptoKey {
  const publicKey = xwingPublicKey(seed);
  const h = handle("private");
  privateKeys.set(h, { seed: seed.slice(), publicKey });
  return h;
}

/** A new keypair. `seed` is the private key: encrypt it before storing it. */
export function generateKemKeyPair() {
  const seed = random(XWING_SIZES.seed);
  const privateKey = privateKeyHandle(seed);
  const raw = privateKeys.get(privateKey)!.publicKey;
  return { seed, privateKey, publicKey: publicKeyHandle(raw), publicKeyJwk: publicKeyJwkOf(raw) };
}

// ───────────────────────────── wrapping ─────────────────────────────

async function wrappingKey(sharedSecret: Uint8Array<ArrayBuffer>, cipherText: Uint8Array, publicKey: Uint8Array, info: string) {
  const salt = new Uint8Array(await subtle().digest("SHA-256", concatBytes(cipherText, publicKey)));
  const ikm = await subtle().importKey("raw", sharedSecret, "HKDF", false, ["deriveKey"]);
  return subtle().deriveKey({ name: "HKDF", hash: "SHA-256", salt, info: utf8(info) }, ikm, { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
}

export async function kemWrap(data: Uint8Array<ArrayBuffer>, publicKey: CryptoKey, purpose: WrapPurpose): Promise<string> {
  const pk = publicKeys.get(publicKey);
  if (!pk) throw new Error("Not an X-Wing public key");
  const { cipherText, sharedSecret } = xwingEncapsulate(pk);
  const info = WRAP_INFO + purpose;
  const iv = random(IV_LENGTH);
  const ct = new Uint8Array(await subtle().encrypt({ name: "AES-GCM", iv, additionalData: utf8(info) }, await wrappingKey(sharedSecret, cipherText, pk, info), data));
  return toB64(concatBytes(new Uint8Array([WRAP_VERSION]), cipherText, iv, ct));
}

/** Throws when the wrap isn't ours to open: another recipient or purpose, or changed bytes. */
export async function kemUnwrap(wrapped: string, privateKey: CryptoKey, purpose: WrapPurpose): Promise<Uint8Array<ArrayBuffer>> {
  const sk = privateKeys.get(privateKey);
  if (!sk) throw new Error("Not an X-Wing private key");
  const raw = fromB64(wrapped);
  const head = 1 + XWING_SIZES.cipherText;
  if (raw.length < head + IV_LENGTH + TAG_LENGTH || raw[0] !== WRAP_VERSION) throw new Error("Invalid wrapped key");
  const cipherText = raw.slice(1, head);
  const info = WRAP_INFO + purpose;
  const key = await wrappingKey(xwingDecapsulate(cipherText, sk.seed), cipherText, sk.publicKey, info);
  return new Uint8Array(await subtle().decrypt({ name: "AES-GCM", iv: raw.slice(head, head + IV_LENGTH), additionalData: utf8(info) }, key, raw.slice(head + IV_LENGTH)));
}
