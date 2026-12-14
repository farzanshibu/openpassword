/**
 * The file the app shares with the macOS AutoFill extension (native/macos), in the App Group container:
 *
 *   <group container>/autofill-v1.json   AutofillFile, written by the app after each sync while unlocked
 *   <group container>/pending/<id>.json  PendingFile, written by the extension (e.g. a passkey it created)
 *
 * Everything secret is encrypted (AES-256-GCM, the same EncBlob format as @openpassword/core):
 *   index       the fillable credentials (AutofillIndex) under a random 256-bit "autofill key" K, aad OPW-AUTOFILL-INDEX
 *   wrappedKey  K under the account's symmetric key, aad OPW-AUTOFILL-KEY
 *   encSymKey   the account's symmetric key under the password-derived key (the account keyset's own encSymKey)
 * so the extension needs the account password (+ the Secret Key, KDF parameters) to open it — or K, which it keeps
 * in its own Keychain item behind Touch ID after the first password unlock. Pending entries are encrypted with K
 * (aad OPW-AUTOFILL-PENDING) and only the vault page (holding K while unlocked) reads them.
 */

export const AUTOFILL_FILE = "autofill-v1.json";
export const AUTOFILL_PENDING_DIR = "pending";
export const AUTOFILL_AAD = { index: "OPW-AUTOFILL-INDEX", key: "OPW-AUTOFILL-KEY", pending: "OPW-AUTOFILL-PENDING" } as const;

export interface EncBlob {
  iv: string;
  ct: string;
}

export interface AutofillHeader {
  version: 1;
  server: string;
  userId: string;
  email: string;
  /** formatted Secret Key — with the encrypted keyset, the same trade-off as the web app's offline copy */
  secretKey: string;
  kdf: { salt: string; iterations: number };
  encSymKey: EncBlob;
  wrappedKey: EncBlob;
}

export interface AutofillFile extends AutofillHeader {
  index: EncBlob;
  updatedAt: number;
}

export interface PendingFile {
  version: 1;
  id: string;
  createdAt: number;
  blob: EncBlob;
}

const B64 = /^[A-Za-z0-9+/]*={0,2}$/;
const isBlob = (b: unknown): b is EncBlob =>
  !!b && typeof b === "object" && typeof (b as EncBlob).iv === "string" && typeof (b as EncBlob).ct === "string" && B64.test((b as EncBlob).iv) && B64.test((b as EncBlob).ct);

/** Validates what the vault page asks to write (and what's read back). */
export function validAutofillFile(f: unknown, maxIndexBytes = 32 * 1024 * 1024): f is AutofillFile {
  if (!f || typeof f !== "object") return false;
  const x = f as AutofillFile;
  return (
    x.version === 1 &&
    typeof x.server === "string" &&
    x.server.length < 512 &&
    typeof x.userId === "string" &&
    /^[\w-]{1,128}$/.test(x.userId) &&
    typeof x.email === "string" &&
    x.email.length < 512 &&
    typeof x.secretKey === "string" &&
    x.secretKey.length < 64 &&
    !!x.kdf &&
    typeof x.kdf.salt === "string" &&
    Number.isSafeInteger(x.kdf.iterations) &&
    x.kdf.iterations >= 100_000 &&
    isBlob(x.encSymKey) &&
    isBlob(x.wrappedKey) &&
    isBlob(x.index) &&
    x.index.ct.length <= maxIndexBytes &&
    Number.isFinite(x.updatedAt)
  );
}

export function validPendingFile(f: unknown): f is PendingFile {
  if (!f || typeof f !== "object") return false;
  const x = f as PendingFile;
  return x.version === 1 && typeof x.id === "string" && /^[A-Za-z0-9-]{1,64}$/.test(x.id) && Number.isFinite(x.createdAt) && isBlob(x.blob) && x.blob.ct.length < 256 * 1024;
}
