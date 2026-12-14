/**
 * Recovery codes for individual and family accounts (see docs/recovery-codes.md).
 *
 * A recovery code is 32 random bytes made on the person's device, shown once as 54 characters (256 bits + a 14-bit
 * checksum, 9 groups of 6 from the Secret Key alphabet). Three independent values come from it with HKDF-SHA256:
 *
 *   id      = HKDF(rc, "OPW-RECOVERY-CODE-ID-v1", 16)    tells the server which code is being used
 *   authKey = HKDF(rc, "OPW-RECOVERY-CODE-AUTH-v1")      SRP-6a secret; the server keeps only the verifier
 *   encKey  = HKDF(rc, "OPW-RECOVERY-CODE-ENC-v1")       wraps the account symmetric key (AAD "OPW-RC-SYM-KEY")
 *
 * The server also keeps the code encrypted with the account symmetric key (AAD "OPW-RC-BACKUP"), so a future keyset
 * rotation can re-wrap without asking for the code. Using the code needs it *and* the account's email inbox (and the
 * second factor, when that's on); the server adds cooldowns and cancels a recovery when the person signs in.
 */
import { SECRET_KEY_ALPHABET, decryptBytes, encryptBytes, importAesKey, randomBytes, sha256, type EncBlob } from "./crypto.ts";
import { concatBytes, toB64, toB64Url, utf8 } from "./encoding.ts";
import { srpVerifier } from "./srp.ts";
import { t } from "./i18n/index.ts";

export const RECOVERY_CODE_CHARS = 54;
const CHECK_BITS = 14;

export class RecoveryCodeFormatError extends Error {}

async function checksum(rc: Uint8Array): Promise<number> {
  const h = await sha256(concatBytes(utf8("OPW-RC-CHECK"), rc));
  return ((h[0] << 6) | (h[1] >> 2)) & ((1 << CHECK_BITS) - 1);
}

/** 32 bytes → "XXXXXX-XXXXXX-…" (9 groups of 6). */
export async function formatRecoveryCode(rc: Uint8Array): Promise<string> {
  if (rc.length !== 32) throw new Error("A recovery code is 32 bytes");
  let bits = 0n;
  for (const b of rc) bits = (bits << 8n) | BigInt(b);
  bits = (bits << BigInt(CHECK_BITS)) | BigInt(await checksum(rc));
  let s = "";
  for (let i = RECOVERY_CODE_CHARS - 1; i >= 0; i--) s += SECRET_KEY_ALPHABET[Number((bits >> BigInt(i * 5)) & 31n)];
  return s.match(/.{6}/g)!.join("-");
}

export function normalizeRecoveryCode(code: string): string {
  return code.toUpperCase().replace(/[\s-]/g, "");
}

/** Parses a typed code back to its 32 bytes. Throws RecoveryCodeFormatError for typos (length, characters, checksum). */
export async function parseRecoveryCode(code: string): Promise<Uint8Array<ArrayBuffer>> {
  const n = normalizeRecoveryCode(code);
  if (n.length !== RECOVERY_CODE_CHARS) throw new RecoveryCodeFormatError(t("A recovery code has {total} characters (you entered {count}).", { total: RECOVERY_CODE_CHARS, count: n.length }));
  let bits = 0n;
  for (const c of n) {
    const i = SECRET_KEY_ALPHABET.indexOf(c);
    if (i < 0) throw new RecoveryCodeFormatError(t("“{c}” isn't used in recovery codes. Check for typos (there's no 0, 1, I or O).", { c }));
    bits = (bits << 5n) | BigInt(i);
  }
  const check = Number(bits & BigInt((1 << CHECK_BITS) - 1));
  let v = bits >> BigInt(CHECK_BITS);
  if (v >> 256n) throw new RecoveryCodeFormatError(t("That isn't a valid recovery code. Check for typos."));
  const rc = new Uint8Array(32);
  for (let i = 31; i >= 0; i--) {
    rc[i] = Number(v & 0xffn);
    v >>= 8n;
  }
  if ((await checksum(rc)) !== check) throw new RecoveryCodeFormatError(t("That recovery code has a typo somewhere. Check each group."));
  return rc;
}

async function hkdf(ikm: Uint8Array<ArrayBuffer>, info: string, bytes = 32): Promise<Uint8Array<ArrayBuffer>> {
  const k = await crypto.subtle.importKey("raw", ikm, "HKDF", false, ["deriveBits"]);
  return new Uint8Array(await crypto.subtle.deriveBits({ name: "HKDF", hash: "SHA-256", salt: new Uint8Array(0), info: utf8(info) }, k, bytes * 8));
}

export interface RecoveryCodeKeys {
  /** base64url, 16 bytes */
  id: string;
  /** base64 SRP secret (x) */
  authKey: string;
  encKey: CryptoKey;
}

export async function deriveRecoveryCodeKeys(rc: Uint8Array<ArrayBuffer>): Promise<RecoveryCodeKeys> {
  if (rc.length !== 32) throw new Error("A recovery code is 32 bytes");
  const [id, auth, enc] = await Promise.all([hkdf(rc, "OPW-RECOVERY-CODE-ID-v1", 16), hkdf(rc, "OPW-RECOVERY-CODE-AUTH-v1"), hkdf(rc, "OPW-RECOVERY-CODE-ENC-v1")]);
  return { id: toB64Url(id), authKey: toB64(auth), encKey: await importAesKey(enc) };
}

export const RC_SYM_KEY_AAD = "OPW-RC-SYM-KEY";
export const RC_BACKUP_AAD = "OPW-RC-BACKUP";

/** What the server stores for a recovery code. */
export interface RecoveryCodeSetup {
  codeId: string;
  verifier: string;
  encSymKey: EncBlob;
  encCodeBackup: EncBlob;
}

/** A new recovery code for an unlocked account: the code to show once, and what to send to the server. */
export async function createRecoveryCode(symKey: CryptoKey): Promise<{ code: string; setup: RecoveryCodeSetup }> {
  const rc = randomBytes(32);
  const k = await deriveRecoveryCodeKeys(rc);
  const symRaw = new Uint8Array(await crypto.subtle.exportKey("raw", symKey));
  return {
    code: await formatRecoveryCode(rc),
    setup: {
      codeId: k.id,
      verifier: srpVerifier(k.authKey),
      encSymKey: await encryptBytes(k.encKey, symRaw, RC_SYM_KEY_AAD),
      encCodeBackup: await encryptBytes(symKey, rc, RC_BACKUP_AAD),
    },
  };
}

/** Opens the account symmetric key the server released after the recovery checks. */
export function openRecoveryCodeSymKey(keys: RecoveryCodeKeys, encSymKey: EncBlob): Promise<Uint8Array<ArrayBuffer>> {
  return decryptBytes(keys.encKey, encSymKey, RC_SYM_KEY_AAD);
}
