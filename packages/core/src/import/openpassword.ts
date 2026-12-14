/** OpenPassword's own exports: the encrypted export (.opwex) and plain JSON. Items keep their history and files. */
import { AttachmentIntegrityError, fileDigest } from "../crypto.ts";
import { newId } from "../crypto.ts";
import { CATEGORY_MAP } from "../categories.ts";
import type { Item, Section } from "../types.ts";
import { ExportPassphraseError, decryptExport, isEncryptedExport, type ExportManifest } from "../export/encrypted.ts";
import { ResultBuilder, parseJson, textOf } from "./build.ts";
import { ImportError, PENDING_FILE_PREFIX, type ImportFile, type ImportOptions, type ImportResult } from "./types.ts";
import { readZip, zipEntry, type ZipEntry } from "./zip.ts";
import { t } from "../i18n/index.ts";

export function isOpenPasswordJson(v: unknown): v is Partial<ExportManifest> {
  if (!v || typeof v !== "object") return false;
  const o = v as Record<string, unknown>;
  return (o.format === "openpassword-export" || o.app === "OpenPassword") && Array.isArray(o.items);
}

export async function importOpenPasswordEncrypted(file: ImportFile, opts: ImportOptions = {}, onProgress?: (f: number) => void): Promise<ImportResult> {
  if (!isEncryptedExport(file.bytes)) throw new ImportError(t("This isn't an OpenPassword encrypted export (.opwex)."));
  if (!opts.passphrase) throw new ImportError(t("This export is encrypted: enter its passphrase."), "passphrase");
  let zip: Uint8Array<ArrayBuffer>;
  try {
    zip = await decryptExport(file.bytes, opts.passphrase, onProgress);
  } catch (e) {
    if (e instanceof ExportPassphraseError) throw new ImportError(t("Wrong passphrase (or the file was changed or damaged)."), "passphrase");
    throw new ImportError((e as Error).message, "unsupported");
  }
  const entries = readZip(zip);
  const m = zipEntry(entries, "export.json");
  if (!m) throw new ImportError(t("The decrypted export has no export.json."));
  const manifest = parseJson(await m.text());
  if (!isOpenPasswordJson(manifest)) throw new ImportError(t("The decrypted export isn't an OpenPassword export."));
  return fromManifest("openpassword-encrypted", "OpenPassword (encrypted export)", manifest, entries, opts);
}

export async function importOpenPasswordJson(file: ImportFile, opts: ImportOptions = {}): Promise<ImportResult> {
  const data = parseJson(textOf(file.bytes));
  if (!isOpenPasswordJson(data)) throw new ImportError(t("This doesn't look like an OpenPassword JSON export."));
  return fromManifest("openpassword-json", "OpenPassword (JSON)", data, [], opts);
}

function fromManifest(format: "openpassword-encrypted" | "openpassword-json", name: string, m: Partial<ExportManifest>, entries: ZipEntry[], opts: ImportOptions): ImportResult {
  const b = new ResultBuilder(format, name, opts);
  for (const v of m.vaults ?? []) b.vault(v.id, v.name, { description: v.description, personal: v.type === "personal" });
  const files = new Map<string, ZipEntry>();
  for (const f of m.files ?? []) {
    const e = zipEntry(entries, f.path || `files/${f.fileId}`);
    if (e) files.set(f.fileId, e);
  }
  const registered = new Set<string>();
  const now = Date.now();
  for (const raw of m.items ?? []) {
    if (!raw || typeof raw !== "object" || !CATEGORY_MAP[raw.category as Item["category"]] || !Array.isArray(raw.sections)) {
      b.skip((raw as { title?: string })?.title ?? "Untitled", t("Not a valid OpenPassword item"));
      continue;
    }
    const item: Item = {
      ...structuredClone(raw),
      id: newId(),
      vaultId: "",
      version: 0,
      shares: [],
      websites: (raw.websites ?? []).map((w) => ({ ...w, id: w.id || newId() })),
      tags: raw.tags ?? [],
      notes: raw.notes ?? "",
      history: structuredClone(raw.history ?? []),
      createdAt: raw.createdAt || now,
      updatedAt: raw.updatedAt || now,
    };
    let missing = 0;
    const fix = (sections: Section[]) => {
      for (const s of sections) {
        for (const f of s.fields) {
          if (!f.file?.fileId) continue;
          const e = files.get(f.file.fileId);
          if (!e) {
            missing++;
            delete f.file;
            continue;
          }
          const id = f.file.fileId;
          if (!registered.has(id)) {
            registered.add(id);
            const digest = f.file.sha256;
            b.files[id] = {
              key: id,
              name: f.file.name,
              size: f.file.size,
              mime: f.file.mime,
              read: async () => {
                const data = await e.read();
                if (digest && (await fileDigest(data)) !== digest) throw new AttachmentIntegrityError();
                return data;
              },
            };
          }
          f.file = { ...f.file, fileId: PENDING_FILE_PREFIX + id };
        }
      }
    };
    fix(item.sections);
    for (const h of item.history) fix(h.snapshot.sections);
    if (missing) b.warn(item.title, format === "openpassword-json" ? t("{missing} attachment(s) aren't in plain JSON exports and weren't imported.", { missing }) : t("{missing} attachment(s) are missing from the export.", { missing }));
    b.add(item, raw.vaultId && b.vaults.some((v) => v.key === raw.vaultId) ? raw.vaultId : undefined);
  }
  return b.result();
}
