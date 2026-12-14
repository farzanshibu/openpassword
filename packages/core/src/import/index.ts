/**
 * Importing from other password managers, browsers and OpenPassword exports.
 *
 *   1. detectImportFormat(file) or pick a source in IMPORT_SOURCES
 *   2. importFile(file, { format })        → ImportResult (pure: nothing is saved; attachments are read lazily)
 *   3. findDuplicates(result, existing)     → which entries are already in the vaults
 *   4. applyImport(result, plan, sink)      → creates vaults, encrypts and uploads files, saves items
 */
import { CATEGORY_MAP } from "../categories.ts";
import { hostname, getPassword, getUsername } from "../items.ts";
import type { CategoryId, FileRef, Item, Section, VaultAttrs, VaultIcon } from "../types.ts";
import { isEncryptedExport } from "../export/encrypted.ts";
import { csvTable, parseJson, textOf } from "./build.ts";
import { import1pux } from "./onepux.ts";
import { import1PasswordCsv, importChromeCsv, importFirefoxCsv, importGenericCsv, importSafariCsv } from "./browsers.ts";
import { importLastPassCsv } from "./lastpass.ts";
import { importBitwardenCsv, importBitwardenJson, isBitwardenJson } from "./bitwarden.ts";
import { importDashlane, isDashlaneCsv } from "./dashlane.ts";
import { importProtonCsv, importProtonJson, isProtonJson } from "./proton.ts";
import { importKeePassXml } from "./keepass.ts";
import { importKeeperCsv, importKeeperJson, isKeeperJson } from "./keeper.ts";
import { importEnpassJson, isEnpassJson } from "./enpass.ts";
import { importNordPassCsv } from "./nordpass.ts";
import { importCxf, isCxf } from "./cxf.ts";
import { importOpenPasswordEncrypted, importOpenPasswordJson, isOpenPasswordJson } from "./openpassword.ts";
import { ImportError, PENDING_FILE_PREFIX, type ImportFile, type ImportFormatId, type ImportNote, type ImportOptions, type ImportResult } from "./types.ts";
import { isZip, readZip } from "./zip.ts";
import { msg, t } from "../i18n/index.ts";

export * from "./types.ts";
export { readZip, writeZip, isZip, crc32, type ZipEntry, type ZipInput } from "./zip.ts";
export { parseXml, type XmlElement } from "./xml.ts";
export { ONEPASSWORD_CATEGORIES } from "./onepux.ts";
export { CXF_OPW_EXTENSION, isCxf, type CxfHeader, type CxfItem, type CxfAccount, type CxfCollection, type CxfCredential, type CxfEditableField } from "./cxf.ts";
export { passkeyFromPkcs8, passkeyToPkcs8 } from "./passkeys.ts";
export { openSshEd25519ToPkcs8, ed25519Pkcs8ToOpenSsh } from "./sshkeys.ts";
export { lastPassDate } from "./lastpass.ts";

type Importer = (file: ImportFile, opts: ImportOptions, onProgress?: (f: number) => void) => Promise<ImportResult>;

export const IMPORTERS: Record<ImportFormatId, Importer> = {
  "1pux": import1pux,
  "1password-csv": import1PasswordCsv,
  "bitwarden-json": importBitwardenJson,
  "bitwarden-csv": importBitwardenCsv,
  "lastpass-csv": importLastPassCsv,
  "chrome-csv": importChromeCsv,
  "firefox-csv": importFirefoxCsv,
  "safari-csv": importSafariCsv,
  "dashlane-csv": importDashlane,
  "proton-pass-json": importProtonJson,
  "proton-pass-csv": importProtonCsv,
  "keepass-xml": importKeePassXml,
  "keeper-csv": importKeeperCsv,
  "keeper-json": importKeeperJson,
  "enpass-json": importEnpassJson,
  "nordpass-csv": importNordPassCsv,
  cxf: importCxf,
  "openpassword-encrypted": importOpenPasswordEncrypted,
  "openpassword-json": importOpenPasswordJson,
  "generic-csv": importGenericCsv,
};

export const FORMAT_NAMES: Record<ImportFormatId, string> = {
  "1pux": "1Password (.1pux)",
  "1password-csv": "1Password (CSV)",
  "bitwarden-json": "Bitwarden (JSON)",
  "bitwarden-csv": "Bitwarden (CSV)",
  "lastpass-csv": "LastPass (CSV)",
  "chrome-csv": "Chrome, Edge or Brave (CSV)",
  "firefox-csv": "Firefox (CSV)",
  "safari-csv": "Safari or Apple Passwords (CSV)",
  "dashlane-csv": "Dashlane (CSV)",
  "proton-pass-json": "Proton Pass (JSON)",
  "proton-pass-csv": "Proton Pass (CSV)",
  "keepass-xml": "KeePass or KeePassXC (XML)",
  "keeper-csv": "Keeper (CSV)",
  "keeper-json": "Keeper (JSON)",
  "enpass-json": "Enpass (JSON)",
  "nordpass-csv": "NordPass (CSV)",
  cxf: "Credential Exchange (CXF)",
  "openpassword-encrypted": "OpenPassword encrypted export (.opwex)",
  "openpassword-json": "OpenPassword (JSON)",
  "generic-csv": "CSV",
};

export interface ImportSource {
  id: string;
  name: string;
  /** formats this source produces, best first */
  formats: ImportFormatId[];
  /** for <input accept> */
  accept: string;
  /** how to export from that app */
  steps: string[];
  note?: string;
}

export const IMPORT_SOURCES: ImportSource[] = [
  {
    id: "1password",
    name: "1Password",
    formats: ["1pux", "1password-csv"],
    accept: ".1pux,.csv",
    steps: [
      msg("Open the {app} app on a Mac or Windows PC and unlock it."),
      msg("Choose File › Export and pick the account."),
      msg("Choose the 1PUX format: it has every item type, sections, attachments and password history. (CSV only has logins and passwords.)"),
      msg("Enter your account password and save the .1pux file."),
    ],
    note: msg("{app} doesn't export passkeys' private keys, so passkeys have to be created again."),
  },
  {
    id: "bitwarden",
    name: "Bitwarden",
    formats: ["bitwarden-json", "bitwarden-csv"],
    accept: ".json,.csv,.zip",
    steps: [msg("In the Bitwarden web vault, open Tools › Export vault (or Settings › Export vault in the apps)."), msg("Choose the file format .json — not “.json (Encrypted)”. A .zip with attachments works too."), msg("Confirm with your master password and save the file.")],
  },
  {
    id: "lastpass",
    name: "LastPass",
    formats: ["lastpass-csv"],
    accept: ".csv",
    steps: [msg("In the LastPass browser extension, open Account › Fix a problem yourself › Export vault items."), msg("Choose Export data for use anywhere and confirm with your master password."), msg("Save the downloaded lastpass_export.csv file.")],
    note: msg("LastPass doesn't include attachments or passkeys in exports."),
  },
  {
    id: "chrome",
    name: msg("Chrome, Edge or Brave"),
    formats: ["chrome-csv"],
    accept: ".csv",
    steps: [msg("Chrome: open Google Password Manager (chrome://password-manager/settings) › Export passwords."), msg("Edge: Settings › Passwords › ⋯ › Export passwords."), msg("Brave: brave://password-manager/settings › Export passwords."), msg("Save the CSV file.")],
  },
  {
    id: "firefox",
    name: "Firefox",
    formats: ["firefox-csv"],
    accept: ".csv",
    steps: [msg("Open Passwords (about:logins)."), msg("Choose ⋯ › Export passwords and confirm."), msg("Save the logins.csv file.")],
  },
  {
    id: "safari",
    name: msg("Safari or Apple Passwords"),
    formats: ["safari-csv"],
    accept: ".csv",
    steps: [msg("Passwords app (macOS 15 or later): File › Export All Passwords to File."), msg("Safari on older macOS: File › Export › Passwords."), msg("Save the CSV file.")],
    note: msg("Apple doesn't export passkeys to files."),
  },
  {
    id: "dashlane",
    name: "Dashlane",
    formats: ["dashlane-csv"],
    accept: ".zip,.csv",
    steps: [msg("In the Dashlane web app, open My account › Settings › Export data."), msg("Choose Export to CSV and confirm."), msg("Upload the downloaded ZIP file (or one of the CSV files in it).")],
  },
  {
    id: "proton",
    name: "Proton Pass",
    formats: ["proton-pass-json", "proton-pass-csv"],
    accept: ".zip,.json,.csv",
    steps: [msg("In Proton Pass, open Settings › Export."), msg("Choose JSON and turn off PGP encryption (or choose CSV)."), msg("Upload the ZIP or CSV file.")],
  },
  {
    id: "keepass",
    name: msg("KeePass or KeePassXC"),
    formats: ["keepass-xml"],
    accept: ".xml",
    steps: [msg("KeePass: File › Export › KeePass XML (2.x)."), msg("KeePassXC: Database › Export › XML File."), msg("Save the XML file. Groups become tags; attachments and history come along.")],
  },
  {
    id: "keeper",
    name: "Keeper",
    formats: ["keeper-json", "keeper-csv"],
    accept: ".json,.csv",
    steps: [msg("In the Keeper web vault, open Settings › Export."), msg("Choose JSON (it keeps record types and custom fields) or CSV."), msg("Save the file.")],
    note: msg("Keeper exports don't include file attachments."),
  },
  {
    id: "enpass",
    name: "Enpass",
    formats: ["enpass-json"],
    accept: ".json",
    steps: [msg("In the Enpass desktop app, open File › Export."), msg("Pick the vault and choose the .json format."), msg("Enter your master password and save the file.")],
  },
  {
    id: "nordpass",
    name: "NordPass",
    formats: ["nordpass-csv"],
    accept: ".csv",
    steps: [msg("In the NordPass desktop app, open Settings › Export Items."), msg("Confirm with your master password and save the CSV file.")],
  },
  {
    id: "cxf",
    name: "Credential Exchange (CXF)",
    formats: ["cxf"],
    accept: ".json,.jcf,.cxf,.zip",
    steps: [msg("Export from any app that writes the FIDO Credential Exchange Format (CXF) JSON, including OpenPassword."), msg("Passkeys, one-time passwords, cards, notes and more come along.")],
  },
  {
    id: "openpassword",
    name: "OpenPassword",
    formats: ["openpassword-encrypted", "openpassword-json"],
    accept: ".opwex,.json",
    steps: [msg("In OpenPassword, open Settings › Export."), msg("Choose the encrypted export (.opwex) to keep attachments and history, or plain JSON."), msg("You'll need the export's passphrase to import a .opwex file.")],
  },
  {
    id: "csv",
    name: msg("Other (CSV)"),
    formats: ["generic-csv"],
    accept: ".csv",
    steps: [msg("Export a CSV file with a header row."), msg("Columns named Title, URL, Username, Password, OTP, Notes, Tags (or similar) are recognised.")],
  },
];

// ───────────────────────────── detection ─────────────────────────────

/** Works out the format from the file's contents (and name). Null when it can't tell. */
export async function detectImportFormat(file: ImportFile): Promise<ImportFormatId | null> {
  const b = file.bytes;
  if (isEncryptedExport(b)) return "openpassword-encrypted";
  if (isZip(b)) {
    let entries;
    try {
      entries = readZip(b);
    } catch {
      return null;
    }
    const names = entries.map((e) => e.name.toLowerCase());
    if (names.some((n) => n === "export.data" || n.endsWith("/export.data"))) return "1pux";
    if (names.some((n) => /(^|\/)index\.jcf$/.test(n))) return "cxf";
    if (names.some((n) => /(^|\/)(credentials|securenotes|payments|ids|personalinfo)\.csv$/.test(n))) return "dashlane-csv";
    if (names.some((n) => /(^|\/)proton pass\//.test(n) || /\.pgp$/.test(n))) return "proton-pass-json";
    const json = entries.find((e) => !e.dir && /\.json$/i.test(e.name));
    if (json) {
      const v = parseJson(await json.text().catch(() => ""));
      if (isProtonJson(v)) return "proton-pass-json";
      if (isBitwardenJson(v)) return "bitwarden-json";
      if (isCxf(v)) return "cxf";
    }
    return null;
  }
  const text = textOf(b).trimStart();
  if (text.startsWith("<")) return /<KeePassFile[\s>]/.test(text.slice(0, 4096)) ? "keepass-xml" : null;
  if (text.startsWith("-----BEGIN PGP MESSAGE-----")) return "proton-pass-json";
  if (text.startsWith("{") || text.startsWith("[")) {
    const v = parseJson(text);
    if (isCxf(v)) return "cxf";
    if (isOpenPasswordJson(v)) return "openpassword-json";
    if (isBitwardenJson(v)) return "bitwarden-json";
    if (isProtonJson(v)) return "proton-pass-json";
    if (isKeeperJson(v)) return "keeper-json";
    if (isEnpassJson(v)) return "enpass-json";
    return null;
  }
  const { header: h } = csvTable(text.split(/\r?\n/, 1)[0] ?? "");
  const has = (...cols: string[]) => cols.every((c) => h.includes(c));
  if (!h.length) return null;
  if (has("login_uri", "type")) return "bitwarden-csv";
  if (has("grouping", "extra")) return "lastpass-csv";
  if (has("url", "username", "password") && (h.includes("httprealm") || h.includes("formactionorigin") || h.includes("guid"))) return "firefox-csv";
  if (has("cardholdername", "type")) return "nordpass-csv";
  if (has("type", "name", "vault") && (h.includes("totp") || h.includes("createtime"))) return "proton-pass-csv";
  if (isDashlaneCsv(h)) return "dashlane-csv";
  if (has("title", "url", "username", "password") && h.includes("otpauth") && (h.includes("archived") || h.includes("favorite") || h.includes("tags"))) return "1password-csv";
  if (has("title", "url", "username", "password") && (h.includes("notes") || h.includes("otpauth"))) return "safari-csv";
  if (has("name", "url", "username", "password")) return "chrome-csv";
  if (/^folder$/.test(h[0]) && /^title$/.test(h[1] ?? "")) return "keeper-csv";
  if (["title", "name", "url", "username", "password", "login"].some((c) => h.includes(c))) return "generic-csv";
  return null;
}

export interface ImportFileOptions extends ImportOptions {
  /** a format, or "auto" (default) to detect it */
  format?: ImportFormatId | "auto";
  /** a source from IMPORT_SOURCES: auto-detection then only accepts that source's formats */
  source?: string;
  /** decryption progress (encrypted exports) */
  onProgress?: (fraction: number) => void;
}

/** Reads a file into items (nothing is saved). Throws ImportError with a message for people. */
export async function importFile(file: ImportFile, o: ImportFileOptions = {}): Promise<ImportResult> {
  let format = o.format && o.format !== "auto" ? o.format : null;
  const source = o.source ? IMPORT_SOURCES.find((s) => s.id === o.source) : undefined;
  if (!format) {
    const detected = await detectImportFormat(file);
    if (source) {
      const head = isZip(file.bytes) ? "zip" : textOf(file.bytes.subarray(0, 256)).trimStart();
      const kind = head === "zip" ? "zip" : head.startsWith("{") || head.startsWith("[") ? "json" : head.startsWith("<") ? "xml" : "csv";
      const fallback = source.formats.find((f) => (kind === "csv" ? f.endsWith("-csv") : kind === "json" ? f.endsWith("-json") || f === "cxf" : false));
      if (detected && source.formats.includes(detected)) format = detected;
      else if (detected === "openpassword-encrypted" || detected === "cxf") format = detected;
      else if ((!detected || detected === "generic-csv") && fallback) format = fallback;
      else throw new ImportError(t("This doesn't look like a {name} export{detected}. Follow the steps to export from {name}, then choose that file.", { name: t(source.name), detected: detected ? t(" (it looks like {value})", { value: FORMAT_NAMES[detected] }) : "" }));
    } else format = detected;
  }
  if (!format) throw new ImportError("OpenPassword couldn't tell what kind of export this is. Choose the app it came from and try again.");
  const r = await IMPORTERS[format](file, o, o.onProgress);
  return r;
}

// ───────────────────────────── stats & duplicates ─────────────────────────────

export interface ImportStats {
  total: number;
  byCategory: Partial<Record<CategoryId, number>>;
  files: number;
  archived: number;
  trashed: number;
}

export function importStats(r: ImportResult, skip?: Set<number>): ImportStats {
  const s: ImportStats = { total: 0, byCategory: {}, files: 0, archived: 0, trashed: 0 };
  const files = new Set<string>();
  r.items.forEach(({ item }, i) => {
    if (skip?.has(i)) return;
    s.total++;
    s.byCategory[item.category] = (s.byCategory[item.category] ?? 0) + 1;
    if (item.archivedAt) s.archived++;
    if (item.trashedAt) s.trashed++;
    for (const sec of item.sections) for (const f of sec.fields) if (f.file?.fileId.startsWith(PENDING_FILE_PREFIX)) files.add(f.file.fileId);
  });
  s.files = files.size;
  return s;
}

const norm = (s: string) => s.trim().toLowerCase().replace(/\s+/g, " ");

/** What makes two items "the same" for de-duplication: category, title, username, password, website host, notes. */
export function itemFingerprint(i: Pick<Item, "category" | "title" | "sections" | "websites" | "notes">): string {
  const host = i.websites.map((w) => (w.url ? hostname(w.url).toLowerCase() : "")).filter(Boolean).sort()[0] ?? "";
  const values = i.sections
    .flatMap((s) => s.fields)
    .filter((f) => f.value && !f.purpose && f.type !== "file" && f.type !== "passkey" && f.type !== "otp")
    .map((f) => `${norm(f.label)}=${f.value.trim()}`)
    .sort()
    .join("|");
  if (i.category === "LOGIN" || i.category === "PASSWORD") return [i.category, norm(i.title), norm(getUsername(i)), getPassword(i), host].join("\u0000");
  return [i.category, norm(i.title), norm(getUsername(i)), getPassword(i), values, norm(i.notes)].join("\u0000");
}

/**
 * Entries that match an item already in the vaults (or an earlier entry in the same file). Returns
 * index → id of the existing item ("" when the match is earlier in the file).
 */
export function findDuplicates(r: ImportResult, existing: Item[]): Map<number, string> {
  const known = new Map<string, string>();
  for (const e of existing) if (!e.trashedAt) known.set(itemFingerprint(e), e.id);
  const seen = new Set<string>();
  const dupes = new Map<number, string>();
  r.items.forEach(({ item }, idx) => {
    const fp = itemFingerprint(item);
    if (known.has(fp)) dupes.set(idx, known.get(fp)!);
    else if (seen.has(fp)) dupes.set(idx, "");
    seen.add(fp);
  });
  return dupes;
}

// ───────────────────────────── applying ─────────────────────────────

/** Where the import saves things. The web app, CLI and SDK each implement it. */
export interface ImportSink {
  createVault(attrs: VaultAttrs): Promise<string>;
  /** encrypt with the vault key (encryptFile) and upload; returns the stored file's reference */
  uploadFile(vaultId: string, file: { name: string; mime: string; data: Uint8Array<ArrayBuffer> }): Promise<FileRef>;
  saveItem(item: Item): Promise<void>;
}

export type VaultTarget = string | { create: VaultAttrs };

export interface ImportPlan {
  /** source vault key → existing vault id, or a vault to create. "" is for entries without a source vault. */
  vaults: Record<string, VaultTarget>;
  /** entries (indexes into result.items) to leave out, e.g. duplicates */
  skip?: Set<number>;
}

export interface ImportProgress {
  done: number;
  total: number;
  title: string;
}

export interface ImportSummary {
  imported: number;
  skipped: number;
  failed: ImportNote[];
  files: number;
  vaultsCreated: { id: string; name: string }[];
  byCategory: Partial<Record<CategoryId, number>>;
}

const VAULT_COLORS = ["#4f7cff", "#30a46c", "#f76b15", "#8e4ec6", "#e5484d", "#0091ff", "#d6409f", "#12a594"];

export function newVaultAttrs(name: string, description = "", n = 0, icon: VaultIcon = "vault"): VaultAttrs {
  return { name: name.slice(0, 100) || "Imported", description, icon, color: VAULT_COLORS[n % VAULT_COLORS.length] };
}

/** The default plan: every source vault goes into `vaultId` (or, with `recreate`, into new vaults of the same names, the personal one into `vaultId`). */
export function defaultImportPlan(r: ImportResult, vaultId: string, recreate = false): ImportPlan {
  const vaults: Record<string, VaultTarget> = { "": vaultId };
  r.vaults.forEach((v, i) => {
    vaults[v.key] = recreate && !v.personal ? { create: newVaultAttrs(v.name, v.description, i) } : vaultId;
  });
  return { vaults };
}

export async function applyImport(r: ImportResult, plan: ImportPlan, sink: ImportSink, onProgress?: (p: ImportProgress) => void, signal?: AbortSignal): Promise<ImportSummary> {
  const summary: ImportSummary = { imported: 0, skipped: plan.skip?.size ?? 0, failed: [], files: 0, vaultsCreated: [], byCategory: {} };
  const created = new Map<string, Promise<string>>();
  const resolveVault = (key: string | undefined): Promise<string> => {
    const target = plan.vaults[key ?? ""] ?? plan.vaults[""];
    if (target === undefined) return Promise.reject(new Error(t("No vault chosen")));
    if (typeof target === "string") return Promise.resolve(target);
    const k = key ?? "";
    if (!created.has(k)) {
      created.set(
        k,
        sink.createVault(target.create).then((id) => {
          summary.vaultsCreated.push({ id, name: target.create.name });
          return id;
        }),
      );
    }
    return created.get(k)!;
  };
  const uploads = new Map<string, Promise<FileRef>>();
  const upload = (vaultId: string, key: string): Promise<FileRef> => {
    const k = `${vaultId}/${key}`;
    if (!uploads.has(k)) {
      const f = r.files[key];
      uploads.set(
        k,
        (async () => {
          if (!f) throw new Error("file missing from the export");
          const data = await f.read();
          const ref = await sink.uploadFile(vaultId, { name: f.name, mime: f.mime, data });
          summary.files++;
          return ref;
        })(),
      );
    }
    return uploads.get(k)!;
  };
  const list = r.items.map((x, i) => ({ ...x, i })).filter((x) => !plan.skip?.has(x.i));
  let done = 0;
  for (const { item: src, vault } of list) {
    if (signal?.aborted) break;
    onProgress?.({ done, total: list.length, title: src.title });
    try {
      const vaultId = await resolveVault(vault);
      const item: Item = structuredClone(src);
      item.vaultId = vaultId;
      const fix = async (sections: Section[], current: boolean) => {
        for (const s of sections) {
          for (const f of s.fields) {
            if (!f.file?.fileId.startsWith(PENDING_FILE_PREFIX)) continue;
            const key = f.file.fileId.slice(PENDING_FILE_PREFIX.length);
            try {
              const ref = await upload(vaultId, key);
              f.file = { ...ref, name: f.file.name || ref.name };
            } catch (e) {
              if (current) summary.failed.push({ title: item.title, message: `The file "${f.file.name}" couldn't be imported: ${(e as Error).message}` });
              delete f.file;
              f.value = f.value || "";
            }
          }
        }
      };
      await fix(item.sections, true);
      for (const h of item.history ?? []) await fix(h.snapshot.sections, false);
      // file fields that lost their file have nothing left to show
      for (const s of item.sections) s.fields = s.fields.filter((f) => f.type !== "file" || f.file || CATEGORY_MAP[item.category].fields.some((t_) => t_.type === "file" && t_.label === f.label));
      await sink.saveItem(item);
      summary.imported++;
      summary.byCategory[item.category] = (summary.byCategory[item.category] ?? 0) + 1;
    } catch (e) {
      summary.failed.push({ title: src.title, message: (e as Error).message || "Couldn't be saved" });
    }
    done++;
  }
  onProgress?.({ done, total: list.length, title: "" });
  return summary;
}
