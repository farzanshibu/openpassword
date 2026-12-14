/**
 * Keeper exports (docs.keeper.io, "Export Vault"):
 *  - CSV, no header row: Folder,Title,Login,Password,Website Address,Notes,Shared Folder,
 *    then custom fields as name,value pairs (TOTP is the custom field "TFC:Keeper" with an otpauth URI)
 *  - JSON: { shared_folders: [...], records: [{ uid, title, $type, login, password, login_url, notes,
 *    custom_fields: { "$oneTimeCode": "otpauth://…", "$paymentCard": {…}, "$text:Label": "…", "Name": "…" },
 *    folders: [{ folder } | { shared_folder, folder? }] }] }
 */
import type { Item } from "../types.ts";
import { ResultBuilder, addField, addOtp, appendNotes, cardTypeName, loginFromRow, put, setAddress, setPassword, setTags, setUsername, textOf, toMonthYear, addUrls, parseJson, setField, templateField } from "./build.ts";
import { parseCsv } from "../csv.ts";
import { ImportError, type ImportFile, type ImportOptions, type ImportResult } from "./types.ts";
import { t } from "../i18n/index.ts";

export async function importKeeperCsv(file: ImportFile, opts: ImportOptions = {}): Promise<ImportResult> {
  const rows = parseCsv(textOf(file.bytes));
  if (!rows.length || rows.every((r) => r.length < 5)) throw new ImportError(t("This doesn't look like a Keeper CSV export (expected Folder, Title, Login, Password, Website Address, Notes… columns)."));
  const b = new ResultBuilder("keeper-csv", "Keeper (CSV)", opts);
  // Some exports start with a header row; skip it.
  const start = /^folder$/i.test(rows[0][0] ?? "") && /^title$/i.test(rows[0][1] ?? "") ? 1 : 0;
  rows.slice(start).forEach((r, i) => {
    const [folder = "", title = "", login = "", password = "", url = "", notes = "", shared = ""] = r;
    const custom: [string, string][] = [];
    for (let j = 7; j + 1 < r.length; j += 2) if (r[j] || r[j + 1]) custom.push([r[j], r[j + 1]]);
    const otp = custom.find(([k, v]) => /^TFC:/i.test(k) || /^otpauth:\/\//i.test(v));
    const item = loginFromRow(b, { title, urls: [url], username: login, password, notes, otp: otp?.[1], tags: [folder, shared] });
    if (!item) return b.skip(`Row ${i + 1 + start}`, t("Empty row"));
    for (const [k, v] of custom) if (v && (!otp || k !== otp[0])) addField(item, { label: k || "field", value: v, section: "Custom fields" });
    b.add(item);
  });
  return b.result();
}

interface KeeperRecord {
  uid?: string;
  title?: string;
  $type?: string;
  login?: string;
  password?: string;
  login_url?: string;
  notes?: string;
  custom_fields?: Record<string, unknown>;
  folders?: { folder?: string; shared_folder?: string }[];
}

export function isKeeperJson(v: unknown): boolean {
  return !!v && typeof v === "object" && Array.isArray((v as { records?: unknown }).records);
}

const s = (v: unknown) => (v === null || v === undefined ? "" : typeof v === "object" ? "" : String(v));

/** "$type:label:1" / "$type:label" / "$type" / "Label" → [type, label]. */
function splitKey(k: string): [string, string] {
  if (!k.startsWith("$")) return ["text", k];
  const parts = k.slice(1).split(":");
  return [parts[0], parts[1] ?? ""];
}

const CATEGORY: Record<string, Item["category"]> = {
  login: "LOGIN",
  bankCard: "CREDIT_CARD",
  bankAccount: "BANK_ACCOUNT",
  address: "IDENTITY",
  contact: "IDENTITY",
  sshKeys: "SSH_KEY",
  databaseCredentials: "DATABASE",
  serverCredentials: "SERVER",
  encryptedNotes: "SECURE_NOTE",
  driverLicense: "DRIVER_LICENSE",
  passport: "PASSPORT",
  softwareLicense: "SOFTWARE_LICENSE",
  membership: "MEMBERSHIP",
  wifiCredentials: "WIRELESS_ROUTER",
  general: "LOGIN",
  file: "DOCUMENT",
  photo: "DOCUMENT",
  ssnCard: "SOCIAL_SECURITY_NUMBER",
  healthInsurance: "MEMBERSHIP",
  birthCertificate: "SECURE_NOTE",
};

export async function importKeeperJson(file: ImportFile, opts: ImportOptions = {}): Promise<ImportResult> {
  const data = parseJson(textOf(file.bytes));
  if (!isKeeperJson(data)) throw new ImportError(t("This doesn't look like a Keeper JSON export (no records)."));
  const b = new ResultBuilder("keeper-json", "Keeper (JSON)", opts);
  for (const r of (data as { records: KeeperRecord[] }).records) {
    const type = r.$type || "login";
    const title = r.title?.trim() || "Untitled";
    let category = CATEGORY[type] ?? "SECURE_NOTE";
    if (category === "LOGIN" && !r.login && !r.password && !r.login_url && !Object.keys(r.custom_fields ?? {}).some((k) => /oneTimeCode|login|password|url/.test(k))) category = "SECURE_NOTE";
    if (category === "DOCUMENT") {
      b.skip(title, t("Keeper file attachments aren't included in JSON exports."));
      continue;
    }
    const item = b.item(category, title);
    if (!CATEGORY[type]) b.warn(title, t("Keeper record type \"{type}\" has no matching category: imported as a Secure Note with its fields.", { type }));
    const loginish = ["LOGIN", "DATABASE", "SERVER", "EMAIL_ACCOUNT"].includes(category);
    if (loginish) {
      setUsername(item, r.login);
      setPassword(item, r.password);
    } else {
      if (r.login) put(item, "username", r.login);
      if (r.password) put(item, category === "WIRELESS_ROUTER" ? "wireless network password" : "password", r.password, { type: "concealed" });
    }
    if (category === "LOGIN") item.websites = item.websites.filter((w) => w.url);
    if (r.login_url) {
      if (category === "SERVER") put(item, "URL", r.login_url);
      else addUrls(item, [r.login_url]);
    }
    item.notes = r.notes ?? "";
    for (const [k, v] of Object.entries(r.custom_fields ?? {})) {
      const [tbl, label] = splitKey(k);
      const values = Array.isArray(v) ? v : [v];
      for (const val of values) customField(b, item, tbl, label, val);
    }
    const tags: string[] = [];
    for (const f of r.folders ?? []) tags.push([f.shared_folder, f.folder].filter(Boolean).join("/"));
    setTags(item, tags);
    b.add(item);
  }
  return b.result();
}

function customField(b: ResultBuilder, item: Item, type: string, label: string, v: unknown) {
  const o = (v && typeof v === "object" ? v : {}) as Record<string, unknown>;
  switch (type) {
    case "oneTimeCode":
      return addOtp(item, s(v));
    case "paymentCard":
      put(item, "number", s(o.cardNumber));
      put(item, "type", cardTypeName("", s(o.cardNumber)));
      put(item, "expiry date", toMonthYear(s(o.cardExpirationDate)));
      put(item, "verification number", s(o.cardSecurityCode));
      return;
    case "cardholderName":
      return put(item, "cardholder name", s(v));
    case "pinCode":
      return put(item, "PIN", s(v), { type: "concealed" });
    case "bankAccount":
      put(item, "type", s(o.accountType));
      put(item, "routing number", s(o.routingNumber));
      put(item, "account number", s(o.accountNumber));
      return;
    case "name": {
      const first = s(o.first);
      const last = s(o.last);
      if (item.category === "IDENTITY") {
        put(item, "first name", first);
        put(item, "initial", s(o.middle));
        put(item, "last name", last);
      } else put(item, item.category === "BANK_ACCOUNT" ? "name on account" : item.category === "SOCIAL_SECURITY_NUMBER" ? "name" : "full name", [first, s(o.middle), last].filter(Boolean).join(" "));
      return;
    }
    case "address":
      return setAddress(item, "address", { street: [s(o.street1), s(o.street2)].filter(Boolean).join(", "), city: s(o.city), state: s(o.state), zip: s(o.zip), country: s(o.country) });
    case "phone":
      return put(item, label || (item.category === "IDENTITY" ? "default phone" : "phone"), [s(o.region), s(o.number), s(o.ext)].filter(Boolean).join(" ") || s(v), { type: "phone" });
    case "email":
      return put(item, label || "email", s(v), { type: "email" });
    case "keyPair":
      put(item, "private key", s(o.privateKey));
      if (o.publicKey) addField(item, { label: "public key", value: s(o.publicKey) });
      return;
    case "host":
      put(item, item.category === "DATABASE" ? "server" : "URL", s(o.hostName));
      put(item, "port", s(o.port));
      return;
    case "licenseNumber":
    case "accountNumber":
      return put(item, item.category === "SOFTWARE_LICENSE" ? "license key" : item.category === "MEMBERSHIP" ? "member ID" : item.category === "BANK_ACCOUNT" ? "account number" : "number", s(v));
    case "birthDate":
      return put(item, item.category === "IDENTITY" ? "birth date" : "date of birth", s(v), { type: "date" });
    case "expirationDate":
      return put(item, item.category === "SOFTWARE_LICENSE" ? "expires" : "expiry date", s(v), { type: "date" });
    case "secret":
    case "securityQuestion":
      return addField(item, { label: label || type, value: typeof v === "object" ? JSON.stringify(v) : s(v), type: "concealed", section: "Custom fields" });
    case "note":
    case "multiline":
      if (!label) return appendNotes(item, s(v));
      return addField(item, { label, value: s(v), type: "multiline", section: "Custom fields" });
    case "url":
      return label ? addField(item, { label, value: s(v), type: "url", section: "Custom fields" }) : addUrls(item, [s(v)]);
    case "passkey":
      return b.warn(item.title, t("Has a passkey: Keeper exports don't include passkeys' private keys."));
    case "fileRef":
      return b.warn(item.title, t("Has file attachments: they aren't included in Keeper JSON exports."));
    default: {
      const value = typeof v === "object" && v !== null ? Object.values(v).filter((x) => typeof x === "string" && x).join(" ") : s(v);
      if (!value) return;
      const lbl = label || type.replace(/([A-Z])/g, " $1").toLowerCase();
      if (!label && item.category !== "SECURE_NOTE" && templateField(item, lbl) && setField(item, lbl, value)) return;
      addField(item, { label: lbl, value, type: /password|pin|secret/i.test(type) ? "concealed" : undefined, section: "Custom fields" });
    }
  }
}
