/**
 * OpenPassword export files.
 *
 * The payload is a ZIP archive:
 *   export.json        { format: "openpassword-export", version: 1, exportedAt, app, account?, vaults[], items[], files[] }
 *   files/<fileId>     each attachment, decrypted
 *
 * Plain JSON exports are export.json on its own (attachments aren't included). The encrypted export (.opwex)
 * wraps the ZIP in a passphrase-encrypted container — see docs/import-export.md for the byte layout:
 *
 *   magic "OPWEXPORT" (9) ‖ header length (u32 BE) ‖ header (UTF-8 JSON) ‖ segment 0 ‖ segment 1 ‖ …
 *
 *   header  = { format: "openpassword-encrypted-export", version: 1, kdf: { name: "scrypt", N, r, p, salt },
 *               cipher: { name: "AES-256-GCM", segmentSize, noncePrefix }, createdAt, app, contents: "zip" }
 *   key     = scrypt(NFKC(passphrase), salt, N, r, p, 32 bytes)
 *   segment = AES-256-GCM(key, nonce_i, plaintext_i, aad = header bytes): segmentSize bytes of the ZIP (the last
 *             one may be shorter or empty) followed by its 16-byte tag
 *   nonce_i = noncePrefix (7 bytes) ‖ i (u32 BE) ‖ 0x01 for the last segment, 0x00 otherwise
 *
 * The header is authenticated by every segment; the counter and last-segment flag stop segments from being
 * reordered, dropped or the file from being truncated.
 */
import { randomBytes } from "../crypto.ts";
import { concatBytes, fromB64, fromUtf8, toB64, utf8 } from "../encoding.ts";
import type { FileRef, Item, VaultIcon, VaultType } from "../types.ts";
import { SCRYPT_DEFAULTS, scrypt, type ScryptParams } from "./scrypt.ts";
import { writeZip, type ZipInput } from "../import/zip.ts";
import { t } from "../i18n/index.ts";

export const EXPORT_FORMAT = "openpassword-export";
export const EXPORT_VERSION = 1;
export const ENCRYPTED_FORMAT = "openpassword-encrypted-export";
export const ENCRYPTED_VERSION = 1;
export const ENCRYPTED_EXTENSION = ".opwex";
const MAGIC = utf8("OPWEXPORT");
const SEGMENT_SIZE = 1 << 20;
const TAG = 16;

export interface ExportVault {
  id: string;
  name: string;
  description: string;
  icon: VaultIcon;
  color: string;
  type: VaultType;
}

export interface ExportManifest {
  format: typeof EXPORT_FORMAT;
  version: number;
  exportedAt: string;
  app: string;
  account?: { name?: string; email?: string };
  vaults: ExportVault[];
  /** full items, including their history; `shares` (links) are left out */
  items: Item[];
  /** attachments in the archive (path relative to the archive root) */
  files: (FileRef & { path: string })[];
}

export interface ExportData {
  account?: { name?: string; email?: string };
  vaults: ExportVault[];
  items: Item[];
  /** attachment bytes by fileId (decrypted); files that are missing are left out of the archive */
  files?: Map<string, { ref: FileRef; data: Uint8Array<ArrayBuffer> }>;
}

/** Every file referenced by the items (current fields and history), de-duplicated by fileId. */
export function exportFileRefs(items: Item[]): FileRef[] {
  const seen = new Map<string, FileRef>();
  const visit = (sections: Item["sections"]) => {
    for (const s of sections) for (const f of s.fields) if (f.file?.fileId && !seen.has(f.file.fileId)) seen.set(f.file.fileId, f.file);
  };
  for (const i of items) {
    visit(i.sections);
    for (const h of i.history ?? []) visit(h.snapshot.sections);
  }
  return [...seen.values()];
}

export function exportManifest(data: ExportData, withFiles: boolean): ExportManifest {
  return {
    format: EXPORT_FORMAT,
    version: EXPORT_VERSION,
    exportedAt: new Date().toISOString(),
    app: "OpenPassword",
    ...(data.account ? { account: data.account } : {}),
    vaults: data.vaults,
    items: data.items.map((i) => {
      const { shares: _shares, ...rest } = i;
      void _shares;
      return rest as Item;
    }),
    files: withFiles ? [...(data.files?.values() ?? [])].map(({ ref }) => ({ ...ref, path: `files/${ref.fileId}` })) : [],
  };
}

/** Plain JSON export (no attachments). */
export function plainJsonExport(data: ExportData): string {
  return JSON.stringify(exportManifest({ ...data, files: undefined }, false), null, 2);
}

/** The ZIP payload: export.json + files/<fileId>. */
export async function exportArchive(data: ExportData): Promise<Uint8Array<ArrayBuffer>> {
  const manifest = exportManifest(data, true);
  const entries: ZipInput[] = [{ name: "export.json", data: JSON.stringify(manifest) }];
  for (const { ref, data: bytes } of data.files?.values() ?? []) entries.push({ name: `files/${ref.fileId}`, data: bytes });
  return writeZip(entries);
}

// ───────────────────────────── the encrypted container ─────────────────────────────

export interface EncryptedExportHeader {
  format: typeof ENCRYPTED_FORMAT;
  version: number;
  kdf: { name: "scrypt"; N: number; r: number; p: number; salt: string };
  cipher: { name: "AES-256-GCM"; segmentSize: number; noncePrefix: string };
  createdAt: string;
  app: string;
  contents: "zip";
}

export class ExportPassphraseError extends Error {
  constructor() {
    super(t("Wrong passphrase, or the file was changed or damaged."));
  }
}

export const isEncryptedExport = (b: Uint8Array) => b.length >= MAGIC.length && MAGIC.every((x, i) => b[i] === x);

const normalizePassphrase = (p: string) => p.normalize("NFKC");

async function deriveKey(passphrase: string, h: EncryptedExportHeader, onProgress?: (f: number) => void): Promise<CryptoKey> {
  const raw = await scrypt(normalizePassphrase(passphrase), fromB64(h.kdf.salt), { N: h.kdf.N, r: h.kdf.r, p: h.kdf.p }, 32, onProgress);
  return globalThis.crypto.subtle.importKey("raw", raw, { name: "AES-GCM" }, false, ["encrypt", "decrypt"]);
}

function nonce(prefix: Uint8Array, i: number, last: boolean): Uint8Array<ArrayBuffer> {
  const n = new Uint8Array(12);
  n.set(prefix, 0);
  new DataView(n.buffer).setUint32(7, i, false);
  n[11] = last ? 1 : 0;
  return n;
}

export interface EncryptOptions {
  kdf?: ScryptParams;
  /** progress 0…1 (key derivation is most of it) */
  onProgress?: (fraction: number) => void;
}

export async function encryptExport(payload: Uint8Array<ArrayBuffer>, passphrase: string, o: EncryptOptions = {}): Promise<Uint8Array<ArrayBuffer>> {
  if (!passphrase) throw new Error(t("A passphrase is needed"));
  const params = o.kdf ?? SCRYPT_DEFAULTS;
  const prefix = randomBytes(7);
  const header: EncryptedExportHeader = {
    format: ENCRYPTED_FORMAT,
    version: ENCRYPTED_VERSION,
    kdf: { name: "scrypt", N: params.N, r: params.r, p: params.p, salt: toB64(randomBytes(16)) },
    cipher: { name: "AES-256-GCM", segmentSize: SEGMENT_SIZE, noncePrefix: toB64(prefix) },
    createdAt: new Date().toISOString(),
    app: "OpenPassword",
    contents: "zip",
  };
  const headerBytes = utf8(JSON.stringify(header));
  const key = await deriveKey(passphrase, header, o.onProgress ? (f) => o.onProgress!(f * 0.8) : undefined);
  const len = new Uint8Array(4);
  new DataView(len.buffer).setUint32(0, headerBytes.length, false);
  const parts: Uint8Array[] = [MAGIC, len, headerBytes];
  const count = Math.max(1, Math.ceil(payload.length / SEGMENT_SIZE));
  for (let i = 0; i < count; i++) {
    const chunk = payload.subarray(i * SEGMENT_SIZE, (i + 1) * SEGMENT_SIZE);
    const ct = await globalThis.crypto.subtle.encrypt({ name: "AES-GCM", iv: nonce(prefix, i, i === count - 1), additionalData: headerBytes }, key, chunk);
    parts.push(new Uint8Array(ct));
    o.onProgress?.(0.8 + (0.2 * (i + 1)) / count);
  }
  return concatBytes(...parts);
}

export function readEncryptedExportHeader(bytes: Uint8Array<ArrayBuffer>): { header: EncryptedExportHeader; headerBytes: Uint8Array<ArrayBuffer>; body: Uint8Array<ArrayBuffer> } {
  if (!isEncryptedExport(bytes)) throw new Error(t("This isn't an OpenPassword encrypted export."));
  const len = new DataView(bytes.buffer, bytes.byteOffset + MAGIC.length, 4).getUint32(0, false);
  if (len > 64 * 1024 || MAGIC.length + 4 + len > bytes.length) throw new Error(t("The export's header is damaged."));
  const headerBytes = bytes.slice(MAGIC.length + 4, MAGIC.length + 4 + len);
  let header: EncryptedExportHeader;
  try {
    header = JSON.parse(fromUtf8(headerBytes)) as EncryptedExportHeader;
  } catch {
    throw new Error(t("The export's header is damaged."));
  }
  if (header.format !== ENCRYPTED_FORMAT) throw new Error(t("This isn't an OpenPassword encrypted export."));
  if (header.version !== ENCRYPTED_VERSION) throw new Error(t("This export was made by a newer version of OpenPassword (format version {version}). Update OpenPassword to import it.", { version: header.version }));
  if (header.kdf?.name !== "scrypt" || header.cipher?.name !== "AES-256-GCM" || header.cipher.segmentSize < 1024 || header.cipher.segmentSize > 64 << 20) throw new Error(t("The export uses settings this version can't read."));
  // refuse absurd KDF settings (a crafted file could otherwise ask for gigabytes of memory)
  if (header.kdf.N > 1 << 20 || header.kdf.r > 32 || header.kdf.p > 16 || 128 * header.kdf.r * header.kdf.N > 1 << 30) throw new Error(t("The export's key derivation settings are out of range."));
  return { header, headerBytes, body: bytes.slice(MAGIC.length + 4 + len) };
}

/** Decrypts an encrypted export and returns the ZIP payload. Throws ExportPassphraseError for a wrong passphrase. */
export async function decryptExport(bytes: Uint8Array<ArrayBuffer>, passphrase: string, onProgress?: (fraction: number) => void): Promise<Uint8Array<ArrayBuffer>> {
  const { header, headerBytes, body } = readEncryptedExportHeader(bytes);
  const key = await deriveKey(passphrase, header, onProgress ? (f) => onProgress(f * 0.8) : undefined);
  const prefix = fromB64(header.cipher.noncePrefix);
  const seg = header.cipher.segmentSize + TAG;
  const count = Math.max(1, Math.ceil(body.length / seg));
  const out: Uint8Array[] = [];
  for (let i = 0; i < count; i++) {
    const chunk = body.subarray(i * seg, (i + 1) * seg);
    if (chunk.length < TAG) throw new ExportPassphraseError();
    try {
      out.push(new Uint8Array(await globalThis.crypto.subtle.decrypt({ name: "AES-GCM", iv: nonce(prefix, i, i === count - 1), additionalData: headerBytes }, key, chunk)));
    } catch {
      throw new ExportPassphraseError();
    }
    onProgress?.(0.8 + (0.2 * (i + 1)) / count);
  }
  return concatBytes(...out);
}

/** Builds and encrypts a full export in one go. */
export async function createEncryptedExport(data: ExportData, passphrase: string, o: EncryptOptions = {}): Promise<Uint8Array<ArrayBuffer>> {
  return encryptExport(await exportArchive(data), passphrase, o);
}
