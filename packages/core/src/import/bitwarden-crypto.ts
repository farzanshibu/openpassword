/**
 * Decrypts a password-protected Bitwarden JSON export ("encrypted": true, "passwordProtected": true).
 *   key  = PBKDF2-SHA256(password, utf8(salt string), kdfIterations)  (kdfType 0; Argon2id, kdfType 1, isn't supported)
 *   enc  = HKDF-Expand(key, "enc", 32), mac = HKDF-Expand(key, "mac", 32)
 *   EncString type 2 = "2.<iv b64>|<ciphertext b64>|<mac b64>", AES-256-CBC, mac = HMAC-SHA256(iv ‖ ciphertext)
 *   encKeyValidation_DO_NOT_EDIT decrypts with the right password; `data` decrypts to the plain export JSON.
 */
import { fromB64 } from "../encoding.ts";

export class BitwardenPasswordError extends Error {}
export class BitwardenUnsupportedError extends Error {}

export interface BitwardenEncryptedExport {
  salt?: string;
  kdfType?: number;
  kdfIterations?: number;
  encKeyValidation_DO_NOT_EDIT?: string;
  data?: string;
}

const utf8 = (s: string) => new TextEncoder().encode(s);
const buf = (b: Uint8Array) => b.buffer.slice(b.byteOffset, b.byteOffset + b.byteLength) as ArrayBuffer;

async function hmac(key: Uint8Array, data: Uint8Array): Promise<Uint8Array> {
  const k = await crypto.subtle.importKey("raw", buf(key), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return new Uint8Array(await crypto.subtle.sign("HMAC", k, buf(data)));
}

/** HKDF-Expand with SHA-256 for a single 32-byte block (Bitwarden's key stretching). */
const expand = (prk: Uint8Array, info: string) => hmac(prk, new Uint8Array([...utf8(info), 1]));

async function decryptEncString(s: string, encKey: CryptoKey, macKey: Uint8Array): Promise<Uint8Array> {
  const m = /^(\d)\.([^|]+)\|([^|]+)\|([^|]+)$/.exec(s);
  if (!m || m[1] !== "2") throw new BitwardenUnsupportedError("unsupported encryption type");
  const iv = fromB64(m[2]);
  const ct = fromB64(m[3]);
  const mac = fromB64(m[4]);
  const want = await hmac(macKey, new Uint8Array([...iv, ...ct]));
  let diff = want.length ^ mac.length;
  for (let i = 0; i < want.length; i++) diff |= want[i] ^ (mac[i] ?? 0);
  if (diff !== 0) throw new BitwardenPasswordError();
  try {
    return new Uint8Array(await crypto.subtle.decrypt({ name: "AES-CBC", iv: buf(iv) }, encKey, buf(ct)));
  } catch {
    throw new BitwardenPasswordError();
  }
}

/** Returns the plain export JSON text. Throws BitwardenPasswordError for a wrong password. */
export async function decryptBitwardenExport(x: BitwardenEncryptedExport, password: string): Promise<string> {
  if (x.kdfType !== undefined && x.kdfType !== 0) throw new BitwardenUnsupportedError("kdf");
  if (!x.salt || !x.data || !x.kdfIterations) throw new BitwardenUnsupportedError("incomplete");
  const base = await crypto.subtle.importKey("raw", buf(utf8(password)), "PBKDF2", false, ["deriveBits"]);
  const master = new Uint8Array(await crypto.subtle.deriveBits({ name: "PBKDF2", hash: "SHA-256", salt: buf(utf8(x.salt)), iterations: x.kdfIterations }, base, 256));
  const encKey = await crypto.subtle.importKey("raw", buf(await expand(master, "enc")), "AES-CBC", false, ["decrypt"]);
  const macKey = await expand(master, "mac");
  if (x.encKeyValidation_DO_NOT_EDIT) await decryptEncString(x.encKeyValidation_DO_NOT_EDIT, encKey, macKey);
  return new TextDecoder().decode(await decryptEncString(x.data, encKey, macKey));
}
