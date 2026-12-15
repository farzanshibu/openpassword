/**
 * Bitwarden exports (bitwarden.com/help/export-your-data, condition-bitwarden-import):
 *  - JSON: { encrypted: false, folders: [{ id, name }], collections?: [...], items: [{ type, name, notes, favorite,
 *    fields: [{ name, value, type }], login?: { uris: [{ uri }], username, password, totp, fido2Credentials },
 *    card?, identity?, secureNote?, sshKey?, passwordHistory, folderId, collectionIds, creationDate, revisionDate }] }
 *    item types: 1 login, 2 secure note, 3 card, 4 identity, 5 SSH key; field types: 0 text, 1 hidden, 2 boolean, 3 linked
 *  - encrypted JSON ({ encrypted: true, … }): password-protected exports (PBKDF2) are decrypted with the passphrase
 *    (bitwarden-crypto.ts); account-restricted and Argon2id ones can't be read — the person is asked to export unencrypted
 *  - CSV: folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp
 *    (organization exports have `collections` instead of `folder`)
 *  - ZIP with attachments: the JSON above plus attachments/<item id>/<file name>
 */
import { fromB64, toB64Url } from "../encoding.ts";
import type { Item, ItemVersion } from "../types.ts";
import {
  ResultBuilder,
  addField,
  addOtp,
  addUrls,
  b64Bytes,
  cardTypeName,
  csvTable,
  fieldByPurpose,
  keyValueLines,
  loginFromRow,
  mimeOf,
  put,
  setAddress,
  setPassword,
  setTags,
  setTimes,
  setUsername,
  textOf,
  toMillis,
  toMonthYear,
  truthy,
} from "./build.ts";
import { BitwardenPasswordError, BitwardenUnsupportedError, decryptBitwardenExport, type BitwardenEncryptedExport } from "./bitwarden-crypto.ts";
import { credentialIdB64, passkeyField, passkeyFromPkcs8 } from "./passkeys.ts";
import { ImportError, type ImportFile, type ImportOptions, type ImportResult } from "./types.ts";
import { isZip, readZip, type ZipEntry } from "./zip.ts";
import { t } from "../i18n/index.ts";

interface BwField {
  name?: string | null;
  value?: string | null;
  type?: number;
}
interface BwFido2 {
  credentialId?: string;
  keyType?: string;
  keyAlgorithm?: string;
  keyCurve?: string;
  keyValue?: string;
  rpId?: string;
  rpName?: string;
  userHandle?: string | null;
  userName?: string | null;
  userDisplayName?: string | null;
  counter?: string | number;
  creationDate?: string;
}
interface BwItem {
  id?: string;
  type?: number;
  name?: string;
  notes?: string | null;
  favorite?: boolean;
  folderId?: string | null;
  collectionIds?: string[] | null;
  organizationId?: string | null;
  fields?: BwField[] | null;
  login?: { uris?: { uri?: string | null }[] | null; username?: string | null; password?: string | null; totp?: string | null; fido2Credentials?: BwFido2[] | null } | null;
  card?: { cardholderName?: string | null; brand?: string | null; number?: string | null; expMonth?: string | null; expYear?: string | null; code?: string | null } | null;
  identity?: Record<string, string | null> | null;
  sshKey?: { privateKey?: string | null; publicKey?: string | null; keyFingerprint?: string | null } | null;
  passwordHistory?: { lastUsedDate?: string; password?: string }[] | null;
  creationDate?: string;
  revisionDate?: string;
  deletedDate?: string | null;
  attachments?: { fileName?: string; id?: string; size?: string }[] | null;
}
interface BwExport {
  encrypted?: boolean;
  passwordProtected?: boolean;
  folders?: { id: string; name: string }[];
  collections?: { id: string; name: string; organizationId?: string }[];
  items?: BwItem[];
}

export function isBitwardenJson(v: unknown): v is BwExport {
  if (!v || typeof v !== "object") return false;
  const o = v as Record<string, unknown>;
  return typeof o.encrypted === "boolean" && (Array.isArray(o.items) || typeof o.data === "string" || "encKeyValidation_DO_NOT_EDIT" in o);
}

export async function importBitwardenJson(file: ImportFile, opts: ImportOptions = {}): Promise<ImportResult> {
  let text: string;
  let attachments = new Map<string, ZipEntry[]>();
  if (isZip(file.bytes)) {
    const entries = readZip(file.bytes);
    const json = entries.find((e) => !e.dir && /(^|\/)[^/]*\.json$/i.test(e.name));
    if (!json) throw new ImportError(t("This ZIP file has no Bitwarden JSON export in it."));
    text = await json.text();
    attachments = new Map();
    for (const e of entries) {
      const m = /(?:^|\/)attachments\/([^/]+)\/[^/]+$/.exec(e.name);
      if (m && !e.dir) attachments.set(m[1], [...(attachments.get(m[1]) ?? []), e]);
    }
  } else text = textOf(file.bytes);
  let data: BwExport;
  try {
    data = JSON.parse(text) as BwExport;
  } catch {
    throw new ImportError(t("This file isn't valid JSON."));
  }
  if (!isBitwardenJson(data)) throw new ImportError(t("This doesn't look like a Bitwarden JSON export."));
  if (data.encrypted) {
    if (!data.passwordProtected) {
      throw new ImportError(t("This is an account-restricted encrypted Bitwarden export, which only Bitwarden can read. In Bitwarden, export again and choose the File format “.json” (not “.json (Encrypted)”)."), "encrypted");
    }
    if (!opts.passphrase) throw new ImportError(t("This export is password-protected: enter the password you chose when exporting it."), "passphrase");
    try {
      data = JSON.parse(await decryptBitwardenExport(data as BitwardenEncryptedExport, opts.passphrase)) as BwExport;
    } catch (e) {
      if (e instanceof BitwardenPasswordError) throw new ImportError(t("Wrong password (or the file was changed or damaged)."), "passphrase");
      if (e instanceof BitwardenUnsupportedError) throw new ImportError(t("This password-protected Bitwarden export uses a key setting OpenPassword can't read. In Bitwarden, export again and choose the File format “.json” (not “.json (Encrypted)”)."), "encrypted");
      throw new ImportError(t("This file isn't valid JSON."));
    }
  }
  const b = new ResultBuilder("bitwarden-json", "Bitwarden (JSON)", opts);
  const folders = new Map((data.folders ?? []).map((f) => [f.id, f.name]));
  for (const c of data.collections ?? []) b.vault(c.id, c.name);
  for (const bi of data.items ?? []) {
    try {
      const item = await convertItem(b, bi, folders, attachments);
      if (!item) continue;
      const col = bi.collectionIds?.find((id) => b.vaults.some((v) => v.key === id));
      b.add(item, col);
      if ((bi.collectionIds?.length ?? 0) > 1) b.warn(item.title, t("Is in more than one collection: imported once, into the first."));
    } catch (e) {
      b.skip(bi.name ?? "Untitled", t("Couldn't be read: {message}", { message: (e as Error).message }));
    }
  }
  return b.result();
}

async function convertItem(b: ResultBuilder, bi: BwItem, folders: Map<string, string>, attachments: Map<string, ZipEntry[]>): Promise<Item | null> {
  const title = bi.name?.trim() || "Untitled";
  let item: Item;
  switch (bi.type) {
    case 1: {
      item = b.item("LOGIN", title);
      const l = bi.login ?? {};
      setUsername(item, l.username);
      setPassword(item, l.password);
      addOtp(item, l.totp);
      item.websites = item.websites.filter((w) => w.url);
      addUrls(item, (l.uris ?? []).map((u) => u.uri ?? ""));
      for (const c of l.fido2Credentials ?? []) {
        const key = c.keyValue ? b64Bytes(c.keyValue) : null;
        if (!key || !c.rpId || !c.credentialId || (c.keyCurve && c.keyCurve !== "P-256")) {
          b.warn(title, t("A passkey for {value} couldn't be imported (unsupported key).", { value: c.rpId ?? t("a website") }));
          continue;
        }
        try {
          const pk = await passkeyFromPkcs8({
            credentialId: credentialIdB64(c.credentialId),
            rpId: c.rpId,
            rpName: c.rpName ?? c.rpId,
            userHandle: c.userHandle ? toB64Url(fromB64(c.userHandle)) : "",
            userName: c.userName ?? "",
            userDisplayName: c.userDisplayName ?? "",
            pkcs8: key,
            createdAt: toMillis(c.creationDate) ?? undefined,
            signCount: Number(c.counter) || 0,
          });
          item.sections[0].fields.push(passkeyField(pk));
        } catch {
          b.warn(title, t("A passkey for {rpId} couldn't be imported (its key couldn't be read).", { rpId: c.rpId }));
        }
      }
      break;
    }
    case 2:
      item = b.item("SECURE_NOTE", title);
      break;
    case 3: {
      item = b.item("CREDIT_CARD", title);
      const c = bi.card ?? {};
      put(item, "cardholder name", c.cardholderName);
      put(item, "type", cardTypeName(c.brand, c.number ?? ""));
      put(item, "number", c.number);
      put(item, "verification number", c.code);
      put(item, "expiry date", toMonthYear(c.expMonth, c.expYear));
      break;
    }
    case 4: {
      item = b.item("IDENTITY", title);
      const id = bi.identity ?? {};
      put(item, "first name", id.firstName);
      put(item, "initial", id.middleName);
      put(item, "last name", id.lastName);
      put(item, "company", id.company);
      put(item, "email", id.email);
      put(item, "default phone", id.phone);
      put(item, "username", id.username);
      if (id.title) addField(item, { label: "title", value: id.title, section: "Identification" });
      setAddress(item, "address", { street: [id.address1, id.address2, id.address3].filter(Boolean).join(", "), city: id.city ?? "", state: id.state ?? "", zip: id.postalCode ?? "", country: id.country ?? "" });
      if (id.ssn) addField(item, { label: "social security number", value: id.ssn, type: "concealed", section: "Identification" });
      if (id.passportNumber) addField(item, { label: "passport number", value: id.passportNumber, section: "Identification" });
      if (id.licenseNumber) addField(item, { label: "license number", value: id.licenseNumber, section: "Identification" });
      break;
    }
    case 5: {
      item = b.item("SSH_KEY", title);
      const k = bi.sshKey ?? {};
      put(item, "private key", k.privateKey);
      if (k.publicKey) addField(item, { label: "public key", value: k.publicKey });
      if (k.keyFingerprint) addField(item, { label: "fingerprint", value: k.keyFingerprint });
      break;
    }
    default:
      b.skip(title, t("Unknown Bitwarden item type {value}", { value: bi.type ?? "?" }));
      return null;
  }
  item.notes = bi.notes ?? "";
  item.favorite = !!bi.favorite;
  setTimes(item, toMillis(bi.creationDate), toMillis(bi.revisionDate));
  if (bi.deletedDate) item.trashedAt = Date.now(); // in Recently Deleted from now: an old date would be purged at once
  const folder = bi.folderId ? folders.get(bi.folderId) : undefined;
  if (folder) setTags(item, [folder]);
  for (const f of bi.fields ?? []) {
    if (f.type === 3) continue; // linked fields point at the login's own username/password
    if (!f.name && !f.value) continue;
    addField(item, { label: f.name || "field", value: f.value ?? "", type: f.type === 1 ? "concealed" : undefined, section: "Custom fields" });
  }
  // attachments (ZIP exports only)
  for (const e of bi.id ? (attachments.get(bi.id) ?? []) : []) {
    const name = e.name.split("/").pop()!;
    addField(item, { label: name, value: name, type: "file", file: b.file(name, e.size, () => e.read(), mimeOf(name)) });
  }
  if (bi.attachments?.length && !(bi.id && attachments.has(bi.id))) b.warn(title, t("Has {count} attachment(s) that aren't in this export file.", { count: bi.attachments.length }));
  // password history → item history
  const hist = (bi.passwordHistory ?? []).filter((h) => h.password).sort((x, y) => (toMillis(y.lastUsedDate) ?? 0) - (toMillis(x.lastUsedDate) ?? 0));
  if (hist.length && fieldByPurpose(item, "PASSWORD")) {
    item.history = hist.map((h): ItemVersion => {
      const { history: _h, shares: _s, id: _i, vaultId: _v, version: _ver, ...snap } = structuredClone(item);
      void [_h, _s, _i, _v, _ver];
      const pw = fieldByPurpose(snap, "PASSWORD");
      if (pw) pw.value = h.password!;
      return { savedAt: toMillis(h.lastUsedDate) ?? item.updatedAt, snapshot: snap };
    });
  }
  return item;
}

export async function importBitwardenCsv(file: ImportFile, opts: ImportOptions = {}): Promise<ImportResult> {
  const tbl = csvTable(textOf(file.bytes));
  if (!tbl.header.includes("login_uri") || !tbl.header.includes("type")) throw new ImportError(t("This doesn't look like a Bitwarden CSV export (expected folder, favorite, type, name, notes, fields, login_uri…)."));
  const b = new ResultBuilder("bitwarden-csv", "Bitwarden (CSV)", opts);
  tbl.rows.forEach((r, i) => {
    const type = (r.type || "login").toLowerCase();
    let item: Item | null;
    if (type === "note") {
      item = b.item("SECURE_NOTE", r.name || "Secure Note");
      item.notes = r.notes ?? "";
    } else if (type === "login") {
      item = loginFromRow(b, { title: r.name, urls: [r.login_uri], username: r.login_username, password: r.login_password, otp: r.login_totp, notes: r.notes });
    } else {
      b.skip(r.name || `Row ${i + 2}`, t("Bitwarden CSV exports don't include {type} items' details: export as JSON to bring them over.", { type }));
      return;
    }
    if (!item) return b.skip(`Row ${i + 2}`, t("Empty row"));
    item.favorite = truthy(r.favorite);
    setTags(item, r.folder ? [r.folder] : (r.collections || "").split(","));
    for (const [k, v] of keyValueLines(r.fields ?? "")) addField(item, { label: k, value: v, section: "Custom fields" });
    b.add(item);
  });
  return b.result();
}
