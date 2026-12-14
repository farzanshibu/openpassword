/**
 * Enpass JSON export (enpass.io/docs, "Export data"): { folders: [{ uuid, title, parent_uuid }], items: [{ uuid,
 * title, category, template_type, note, favorite, archived, trashed, createdAt, updated_at, folders: [uuid],
 * fields: [{ label, type, value, sensitive, deleted, order }], attachments: [{ name, kind, data (base64), size }] }] }
 *
 * Field types include username, email, password, url, totp, section, ccName, ccNumber, ccCvc, ccExpiry, ccPin,
 * ccType, ccBankname, ccValidfrom, phone, date, multiline, pin, text.
 */
import type { CategoryId, Item } from "../types.ts";
import { ResultBuilder, addField, addOtp, addUrls, b64Bytes, cardTypeName, fieldByPurpose, mimeOf, parseJson, setField, setPassword, setTags, setTimes, setUsername, templateField, textOf, toMillis, toMonthYear } from "./build.ts";
import { ImportError, type ImportFile, type ImportOptions, type ImportResult } from "./types.ts";
import { t } from "../i18n/index.ts";

interface EnField {
  label?: string;
  type?: string;
  value?: string;
  sensitive?: number | boolean;
  deleted?: number | boolean;
  order?: number;
}
interface EnItem {
  uuid?: string;
  title?: string;
  category?: string;
  template_type?: string;
  note?: string;
  favorite?: number | boolean;
  archived?: number | boolean;
  trashed?: number | boolean;
  createdAt?: number;
  updated_at?: number;
  folders?: string[];
  fields?: EnField[];
  attachments?: { name?: string; kind?: string; data?: string; size?: number }[];
}
interface EnExport {
  folders?: { uuid: string; title: string; parent_uuid?: string }[];
  items?: EnItem[];
}

export function isEnpassJson(v: unknown): v is EnExport {
  if (!v || typeof v !== "object") return false;
  const items = (v as EnExport).items;
  return Array.isArray(items) && items.some((i) => i && typeof i === "object" && ("template_type" in i || ("fields" in i && "uuid" in i && "category" in i)));
}

function categoryOf(i: EnItem): CategoryId {
  const tpl = (i.template_type ?? "").toLowerCase();
  const c = (i.category ?? "").toLowerCase();
  if (c === "creditcard" || tpl.startsWith("creditcard")) return "CREDIT_CARD";
  if (c === "note" || tpl.startsWith("note")) return "SECURE_NOTE";
  if (c === "password" || tpl.startsWith("password")) return "PASSWORD";
  if (tpl.includes("bank") || tpl === "finance.bankaccount") return "BANK_ACCOUNT";
  if (tpl.includes("passport")) return "PASSPORT";
  if (tpl.includes("driving") || tpl.includes("driver")) return "DRIVER_LICENSE";
  if (tpl.includes("ssn") || tpl.includes("socialsecurity")) return "SOCIAL_SECURITY_NUMBER";
  if (tpl.includes("wifi") || tpl.includes("router")) return "WIRELESS_ROUTER";
  if (tpl.includes("database")) return "DATABASE";
  if (tpl.includes("server") || tpl.includes("ftp")) return "SERVER";
  if (tpl.includes("email")) return "EMAIL_ACCOUNT";
  if (tpl.includes("license") || c === "license") return "SOFTWARE_LICENSE";
  if (tpl.includes("membership")) return "MEMBERSHIP";
  if (c === "identity" || tpl.startsWith("identity")) return "IDENTITY";
  if (c === "login" || tpl.startsWith("login")) return "LOGIN";
  return i.fields?.some((f) => f.type === "password" || f.type === "username") ? "LOGIN" : "SECURE_NOTE";
}

const CC: Record<string, string> = { ccname: "cardholder name", ccnumber: "number", cccvc: "verification number", ccpin: "PIN", ccbankname: "issuing bank" };

export async function importEnpassJson(file: ImportFile, opts: ImportOptions = {}): Promise<ImportResult> {
  const data = parseJson(textOf(file.bytes));
  if (!isEnpassJson(data)) throw new ImportError(t("This doesn't look like an Enpass JSON export."));
  const b = new ResultBuilder("enpass-json", "Enpass (JSON)", opts);
  const folders = new Map((data.folders ?? []).map((f) => [f.uuid, f]));
  const folderPath = (id: string): string => {
    const f = folders.get(id);
    if (!f) return "";
    const parent = f.parent_uuid ? folderPath(f.parent_uuid) : "";
    return parent ? `${parent}/${f.title}` : f.title;
  };
  for (const ei of data.items ?? []) {
    const category = categoryOf(ei);
    const item = b.item(category, ei.title ?? "");
    if (category === "LOGIN") item.websites = item.websites.filter((w) => w.url);
    let section = "";
    const fields = [...(ei.fields ?? [])].filter((f) => !f.deleted).sort((x, y) => (x.order ?? 0) - (y.order ?? 0));
    for (const f of fields) {
      const type = (f.type ?? "text").toLowerCase();
      const value = f.value ?? "";
      const label = f.label?.trim() || type;
      if (type === "section") {
        section = label;
        continue;
      }
      if (!value) continue;
      if (type === "username" && !fieldByPurpose(item, "USERNAME")?.value && category !== "IDENTITY") {
        setUsername(item, value);
        continue;
      }
      if (type === "password" && fieldByPurpose(item, "PASSWORD") && !fieldByPurpose(item, "PASSWORD")!.value) {
        setPassword(item, value);
        continue;
      }
      if (type === "url" && (category === "LOGIN" || category === "PASSWORD") && !section) {
        if (category === "PASSWORD") item.websites = item.websites.filter((w) => w.url);
        addUrls(item, [value]);
        continue;
      }
      if (type === "totp") {
        addOtp(item, value, "one-time password", section || undefined);
        continue;
      }
      if (category === "CREDIT_CARD") {
        if (CC[type] && setField(item, CC[type], value)) continue;
        if (type === "ccexpiry" && setField(item, "expiry date", toMonthYear(value))) continue;
        if (type === "ccvalidfrom" && setField(item, "valid from", toMonthYear(value))) continue;
        if (type === "cctype" && setField(item, "type", cardTypeName(value))) continue;
      }
      // a template field with the same label
      if (!section && templateField(item, label) && !templateField(item, label)!.value && setField(item, label, value)) continue;
      addField(item, {
        label,
        value,
        type: type === "email" ? "email" : type === "phone" ? "phone" : type === "date" ? "date" : type === "url" ? "url" : type === "multiline" ? "multiline" : f.sensitive || type === "password" || type === "pin" || type === "ccpin" || type === "cccvc" ? "concealed" : undefined,
        section: section || (category === "LOGIN" || category === "PASSWORD" ? "" : "More"),
      });
    }
    item.notes = ei.note ?? "";
    item.favorite = !!ei.favorite;
    setTimes(item, toMillis(ei.createdAt), toMillis(ei.updated_at));
    if (ei.archived) item.archivedAt = item.updatedAt;
    if (ei.trashed) item.trashedAt = Date.now();
    setTags(item, (ei.folders ?? []).map(folderPath));
    for (const a of ei.attachments ?? []) {
      const name = a.name || "attachment";
      const bytes = a.data ? b64Bytes(a.data) : null;
      if (!bytes) {
        b.warn(item.title, t("The attachment \"{name}\" has no data in the export.", { name }));
        continue;
      }
      addField(item, { label: name, value: name, type: "file", file: b.file(name, bytes.length, async () => bytes, a.kind || mimeOf(name)) });
    }
    b.add(item);
  }
  return b.result();
}
