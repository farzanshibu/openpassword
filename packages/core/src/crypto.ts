/**
 * End-to-end encryption for OpenPassword.
 *
 * Key hierarchy (the server never sees anything it could decrypt):
 *
 *   password ─PBKDF2(650k)─┐
 *                          XOR ─► MUK ─HKDF─► encKey  (wraps the account symmetric key)
 *   Secret Key ───HKDF─────┘          └─HKDF─► authKey (never sent: it's the SRP-6a secret; the server stores
 *                                                       only the verifier g^x mod N, see srp.ts)
 *
 *   symKey (random AES-256)      wraps the user's X-Wing private key (a 32-byte seed)
 *   X-Wing keypair               hybrid X25519 + ML-KEM-768 (kem.ts): the public key wraps vault keys, so vaults can
 *                                be shared with other users
 *   vaultKey (random AES-256)    encrypts vault attributes, items and file attachments
 *   share secret (random 32 B)   in the link fragment only; HKDF gives the share id, the retrieval token
 *                                and the AES-256 key of the shared-item snapshot (deriveShareSecret)
 */
import { concatBytes, fromB64, fromUtf8, toB64, toB64Url, toHex, utf8 } from "./encoding.ts";
import { generateKemKeyPair, kemUnwrap, kemWrap, privateKeyHandle, publicKeyBytes, publicKeyHandle, xwingPublicKey, type PublicKeyJwk } from "./kem.ts";
import { t } from "./i18n/index.ts";

export { isPublicKeyJwk, isWrappedKey, type PublicKeyJwk } from "./kem.ts";

export const KDF_ITERATIONS = 650_000;
export const SECRET_KEY_ALPHABET = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ"; // 32 symbols, no 0/1/I/O
const SECRET_KEY_VERSION = "K2";

const subtle = () => {
  const s = globalThis.crypto?.subtle;
  if (!s) throw new Error(t("WebCrypto (crypto.subtle) is not available in this environment"));
  return s;
};

export interface EncBlob {
  /** base64 12-byte AES-GCM nonce */
  iv: string;
  /** base64 ciphertext + tag */
  ct: string;
}

export function randomBytes(n: number): Uint8Array<ArrayBuffer> {
  const b = new Uint8Array(n);
  globalThis.crypto.getRandomValues(b);
  return b;
}

/** Uniform random integer in [0, max) via rejection sampling. */
export function randomInt(max: number): number {
  if (max <= 0 || max > 2 ** 32) throw new Error("randomInt: bad range");
  const limit = Math.floor(2 ** 32 / max) * max;
  const buf = new Uint32Array(1);
  for (;;) {
    globalThis.crypto.getRandomValues(buf);
    if (buf[0] < limit) return buf[0] % max;
  }
}

/** 26-char base32-ish id, similar in spirit to the ids in item URLs. */
export function newId(): string {
  const a = "abcdefghijklmnopqrstuvwxyz234567";
  let s = "";
  for (const b of randomBytes(26)) s += a[b & 31];
  return s;
}

// ───────────────────────────── Secret Key ─────────────────────────────

/** e.g. K2-7KXQ9P-M4TRWZ-H8N3C-5VJ2D-QXB6F-9LTE4 (160 bits of entropy). */
export function generateSecretKey(): string {
  const chars = Array.from({ length: 32 }, () => SECRET_KEY_ALPHABET[randomInt(32)]).join("");
  const groups = [chars.slice(0, 6), chars.slice(6, 12)];
  for (let i = 12; i < 32; i += 5) groups.push(chars.slice(i, i + 5));
  return [SECRET_KEY_VERSION, ...groups].join("-");
}

export function normalizeSecretKey(sk: string): string {
  return sk.toUpperCase().replace(/[^0-9A-Z]/g, "");
}

export function isValidSecretKey(sk: string): boolean {
  const n = normalizeSecretKey(sk);
  if (!n.startsWith(SECRET_KEY_VERSION) || n.length !== SECRET_KEY_VERSION.length + 32) return false;
  return [...n.slice(SECRET_KEY_VERSION.length)].every((c) => SECRET_KEY_ALPHABET.includes(c));
}

export function formatSecretKey(sk: string): string {
  const n = normalizeSecretKey(sk);
  const body = n.slice(2);
  const groups = [body.slice(0, 6), body.slice(6, 12)];
  for (let i = 12; i < body.length; i += 5) groups.push(body.slice(i, i + 5));
  return [n.slice(0, 2), ...groups.filter(Boolean)].join("-");
}

// ───────────────────────────── Primitives ─────────────────────────────

async function hkdf(ikm: Uint8Array<ArrayBuffer>, salt: Uint8Array<ArrayBuffer>, info: string, bytes = 32) {
  const k = await subtle().importKey("raw", ikm, "HKDF", false, ["deriveBits"]);
  const bits = await subtle().deriveBits({ name: "HKDF", hash: "SHA-256", salt, info: utf8(info) }, k, bytes * 8);
  return new Uint8Array(bits);
}

async function pbkdf2(password: string, salt: Uint8Array<ArrayBuffer>, iterations: number) {
  const k = await subtle().importKey("raw", utf8(password), "PBKDF2", false, ["deriveBits"]);
  const bits = await subtle().deriveBits({ name: "PBKDF2", hash: "SHA-256", salt, iterations }, k, 256);
  return new Uint8Array(bits);
}

export async function sha256(data: Uint8Array<ArrayBuffer> | string): Promise<Uint8Array<ArrayBuffer>> {
  return new Uint8Array(await subtle().digest("SHA-256", typeof data === "string" ? utf8(data) : data));
}

export async function sha1Hex(data: string): Promise<string> {
  const d = new Uint8Array(await subtle().digest("SHA-1", utf8(data)));
  return Array.from(d, (x) => x.toString(16).padStart(2, "0")).join("").toUpperCase();
}

export function importAesKey(raw: Uint8Array<ArrayBuffer>, extractable = false): Promise<CryptoKey> {
  return subtle().importKey("raw", raw, { name: "AES-GCM" }, extractable, ["encrypt", "decrypt"]);
}

export async function exportAesKey(key: CryptoKey): Promise<Uint8Array<ArrayBuffer>> {
  return new Uint8Array(await subtle().exportKey("raw", key));
}

export async function generateAesKey(): Promise<CryptoKey> {
  return importAesKey(randomBytes(32), true);
}

export async function encryptBytes(
  key: CryptoKey,
  data: Uint8Array<ArrayBuffer>,
  aad?: string,
): Promise<EncBlob> {
  const iv = randomBytes(12);
  const ct = await subtle().encrypt(
    { name: "AES-GCM", iv, ...(aad ? { additionalData: utf8(aad) } : {}) },
    key,
    data,
  );
  return { iv: toB64(iv), ct: toB64(ct) };
}

export async function decryptBytes(key: CryptoKey, blob: EncBlob, aad?: string): Promise<Uint8Array<ArrayBuffer>> {
  const pt = await subtle().decrypt(
    { name: "AES-GCM", iv: fromB64(blob.iv), ...(aad ? { additionalData: utf8(aad) } : {}) },
    key,
    fromB64(blob.ct),
  );
  return new Uint8Array(pt);
}

export async function encryptJSON(key: CryptoKey, value: unknown, aad?: string): Promise<EncBlob> {
  return encryptBytes(key, utf8(JSON.stringify(value)), aad);
}

export async function decryptJSON<T>(key: CryptoKey, blob: EncBlob, aad?: string): Promise<T> {
  return JSON.parse(fromUtf8(await decryptBytes(key, blob, aad))) as T;
}

// ───────────────────────────── File attachments ─────────────────────────────

/*
 * Each file's SHA-256 is kept in its field inside the encrypted item (FileRef.sha256), so the server can't swap,
 * truncate or roll back a file without being caught: the ciphertext (iv(12) || AES-GCM) has that digest as
 * associated data, and the decrypted bytes are hashed and compared on every download.
 */
const fileAad = (digest: string) => utf8(`OPW-FILE-v1:${digest}`);

/** The downloaded file isn't the one that was attached. */
export class AttachmentIntegrityError extends Error {
  constructor() {
    super(t("This file failed its integrity check: what the server sent isn't the file that was attached. Nothing was opened."));
    this.name = "AttachmentIntegrityError";
  }
}

/** base64 SHA-256 of a file's contents: what goes into FileRef.sha256. */
export async function fileDigest(data: Uint8Array<ArrayBuffer>): Promise<string> {
  return toB64(await sha256(data));
}

export async function encryptFile(key: CryptoKey, data: Uint8Array<ArrayBuffer>): Promise<Uint8Array<ArrayBuffer>> {
  const iv = randomBytes(12);
  const ct = new Uint8Array(await subtle().encrypt({ name: "AES-GCM", iv, additionalData: fileAad(await fileDigest(data)) }, key, data));
  return concatBytes(iv, ct);
}

/** `ref` is the file's reference from the item: without a matching digest nothing is returned. */
export async function decryptFile(key: CryptoKey, data: Uint8Array<ArrayBuffer>, ref: { sha256?: string }): Promise<Uint8Array<ArrayBuffer>> {
  if (!ref?.sha256) throw new AttachmentIntegrityError();
  let out: Uint8Array<ArrayBuffer>;
  try {
    out = new Uint8Array(await subtle().decrypt({ name: "AES-GCM", iv: data.slice(0, 12), additionalData: fileAad(ref.sha256) }, key, data.slice(12)));
  } catch {
    throw new AttachmentIntegrityError();
  }
  if ((await fileDigest(out)) !== ref.sha256) throw new AttachmentIntegrityError();
  return out;
}

// ───────────────────────────── Account keys ─────────────────────────────

export interface DerivedKeys {
  /** AES-GCM key that wraps the account symmetric key. Never leaves the device. */
  encKey: CryptoKey;
  /** base64 proof of knowledge of password + Secret Key. Server stores scrypt(authKey). */
  authKey: string;
}

export function normalizePassword(pw: string): string {
  return pw.normalize("NFKD").trim();
}

export async function deriveKeys(
  password: string,
  secretKey: string,
  email: string,
  saltB64: string,
  iterations = KDF_ITERATIONS,
): Promise<DerivedKeys> {
  const em = utf8(email.trim().toLowerCase());
  const salt = await hkdf(fromB64(saltB64), em, "OPW-PBKDF2-SALT");
  const pw = await pbkdf2(normalizePassword(password), salt, iterations);
  const sk = await hkdf(utf8(normalizeSecretKey(secretKey)), em, "OPW-SECRET-KEY");
  const muk = new Uint8Array(32);
  for (let i = 0; i < 32; i++) muk[i] = pw[i] ^ sk[i];
  const encRaw = await hkdf(muk, new Uint8Array(0), "OPW-ENC");
  const authRaw = await hkdf(muk, new Uint8Array(0), "OPW-AUTH");
  return { encKey: await importAesKey(encRaw), authKey: toB64(authRaw) };
}

/** What the server stores for a user's keys. All of it is opaque without password + Secret Key. */
export interface Keyset {
  publicKey: PublicKeyJwk;
  encPrivateKey: EncBlob;
  encSymKey: EncBlob;
}

export interface UnlockedKeyset {
  symKey: CryptoKey;
  privateKey: CryptoKey;
  publicKey: CryptoKey;
  publicKeyJwk: PublicKeyJwk;
}

export async function createKeyset(encKey: CryptoKey): Promise<{ keyset: Keyset; unlocked: UnlockedKeyset }> {
  const symRaw = randomBytes(32);
  const symKey = await importAesKey(symRaw, true);
  const pair = generateKemKeyPair();
  const keyset: Keyset = {
    publicKey: pair.publicKeyJwk,
    encPrivateKey: await encryptBytes(symKey, pair.seed, "OPW-PRIVATE-KEY"),
    encSymKey: await encryptBytes(encKey, symRaw, "OPW-SYM-KEY"),
  };
  return {
    keyset,
    unlocked: { symKey, privateKey: pair.privateKey, publicKey: pair.publicKey, publicKeyJwk: pair.publicKeyJwk },
  };
}

export async function unlockKeyset(encKey: CryptoKey, keyset: Keyset): Promise<UnlockedKeyset> {
  return unlockKeysetWithSymKey(await decryptBytes(encKey, keyset.encSymKey, "OPW-SYM-KEY"), keyset);
}

/** Unlock with the raw account symmetric key (SSO devices hold it wrapped by a device key). */
export async function unlockKeysetWithSymKey(symRaw: Uint8Array<ArrayBuffer>, keyset: Keyset): Promise<UnlockedKeyset> {
  const symKey = await importAesKey(symRaw, true);
  const seed = await decryptBytes(symKey, keyset.encPrivateKey, "OPW-PRIVATE-KEY");
  // the public key others wrap to must be the one that belongs to our private key, whatever the server says
  const own = xwingPublicKey(seed);
  if (toB64Url(own) !== toB64Url(publicKeyBytes(keyset.publicKey))) throw new Error(t("The account's public key doesn't match its private key"));
  return { symKey, privateKey: privateKeyHandle(seed), publicKey: publicKeyHandle(own), publicKeyJwk: keyset.publicKey };
}

/** Re-wrap the account symmetric key after a password change. */
export async function rewrapSymKey(oldEncKey: CryptoKey, newEncKey: CryptoKey, keyset: Keyset): Promise<EncBlob> {
  const symRaw = await decryptBytes(oldEncKey, keyset.encSymKey, "OPW-SYM-KEY");
  return encryptBytes(newEncKey, symRaw, "OPW-SYM-KEY");
}

export async function importPublicKey(jwk: PublicKeyJwk): Promise<CryptoKey> {
  return publicKeyHandle(publicKeyBytes(jwk));
}

// ───────────────────────────── Vault keys ─────────────────────────────

/** Encrypt a raw vault key to a user's public key (for vault access grants). */
export async function wrapVaultKey(vaultKey: CryptoKey, publicKey: CryptoKey): Promise<string> {
  return kemWrap(await exportAesKey(vaultKey), publicKey, "key");
}

export async function unwrapVaultKey(wrapped: string, privateKey: CryptoKey): Promise<CryptoKey> {
  const raw = await kemUnwrap(wrapped, privateKey, "key");
  // extractable so the key can be re-wrapped for other members when sharing the vault
  return importAesKey(raw, true);
}

// ───────────────────────────── Item sharing ─────────────────────────────

export async function createShareKey(): Promise<{ key: CryptoKey; fragment: string }> {
  const raw = randomBytes(32);
  return { key: await importAesKey(raw), fragment: toB64Url(raw) };
}

export function importShareKey(fragment: string): Promise<CryptoKey> {
  return importAesKey(fromB64(fragment));
}

/**
 * Share links with a retrieval token (link format 2): one random 32-byte secret, kept only in the link's
 * #fragment, from which the client derives three independent values with HKDF-SHA256:
 *
 *   id    = HKDF(secret, "OPW-SHARE-ID", 16)     the share's public id (base64url)
 *   token = HKDF(secret, "OPW-SHARE-TOKEN", 32)  sent in the body of POST /api/shares/{id}/open; the server keeps
 *                                               only sha256(token), so it can check a token but not make one
 *   key   = HKDF(secret, "OPW-SHARE-KEY", 32)    AES-256-GCM key for the item snapshot; never leaves the browser
 *
 * Knowing the id (from logs, the share list…) is not enough to fetch the ciphertext or burn a one-time link, and
 * the token reveals nothing about the key.
 */
export interface ShareSecret {
  /** base64url of the 32-byte secret: the link's fragment */
  secret: string;
  id: string;
  /** base64url retrieval token */
  token: string;
  /** hex sha256 of the token bytes, what the server stores */
  tokenHash: string;
  key: CryptoKey;
}

export async function deriveShareSecret(secret: string): Promise<ShareSecret> {
  const raw = fromB64(secret);
  if (raw.length !== 32) throw new Error(t("Invalid share secret"));
  const none = new Uint8Array(0);
  const [id, token, key] = await Promise.all([hkdf(raw, none, "OPW-SHARE-ID", 16), hkdf(raw, none, "OPW-SHARE-TOKEN"), hkdf(raw, none, "OPW-SHARE-KEY")]);
  return { secret: toB64Url(raw), id: toB64Url(id), token: toB64Url(token), tokenHash: toHex(await sha256(token)), key: await importAesKey(key) };
}

export function createShareSecret(): Promise<ShareSecret> {
  return deriveShareSecret(toB64Url(randomBytes(32)));
}

export function newSalt(): string {
  return toB64(randomBytes(16));
}

// ───────────────────────────── shared keypairs (groups, account recovery) ─────────────────────────────

/**
 * A keypair owned by a group of people: an X-Wing keypair whose private key is encrypted with a
 * random AES "holder key", and that holder key is wrapped to each holder's public key.
 */
export interface SharedKeypair {
  holderKey: CryptoKey;
  publicKey: CryptoKey;
  publicKeyJwk: PublicKeyJwk;
  privateKey: CryptoKey;
  encPrivateKey: EncBlob;
}

export async function createSharedKeypair(aad: string): Promise<SharedKeypair> {
  const holderKey = await generateAesKey();
  const pair = generateKemKeyPair();
  return {
    holderKey,
    publicKey: pair.publicKey,
    publicKeyJwk: pair.publicKeyJwk,
    privateKey: pair.privateKey,
    encPrivateKey: await encryptBytes(holderKey, pair.seed, aad),
  };
}

export async function openSharedPrivateKey(holderKey: CryptoKey, encPrivateKey: EncBlob, aad: string): Promise<CryptoKey> {
  return privateKeyHandle(await decryptBytes(holderKey, encPrivateKey, aad));
}

export const groupAad = (groupId: string) => `group:${groupId}`;
export const RECOVERY_AAD = "OPW-RECOVERY";

/** Wrap / unwrap 32 raw bytes (e.g. the account symmetric key) to an X-Wing public key. */
export async function wrapRaw(raw: Uint8Array<ArrayBuffer>, publicKey: CryptoKey): Promise<string> {
  return kemWrap(raw, publicKey, "account-key");
}

export async function unwrapRaw(wrapped: string, privateKey: CryptoKey): Promise<Uint8Array<ArrayBuffer>> {
  return kemUnwrap(wrapped, privateKey, "account-key");
}
