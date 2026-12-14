/** Helpers the importers share: building items field by field, CSV records, dates, card types, MIME types. */
import { newId } from "../crypto.ts";
import { parseCsv } from "../csv.ts";
import { fromUtf8 } from "../encoding.ts";
import { newItem, newWebsite, normalizeUrl, detectCardType } from "../items.ts";
import type { Address, CategoryId, Field, FieldType, Item, Section } from "../types.ts";
import { PENDING_FILE_PREFIX, type ImportFormatId, type ImportedFile, type ImportNote, type ImportOptions, type ImportResult, type SourceVault } from "./types.ts";

export class ResultBuilder {
  vaults: SourceVault[] = [];
  items: ImportResult["items"] = [];
  files: Record<string, ImportedFile> = {};
  skipped: ImportNote[] = [];
  warnings: ImportNote[] = [];
  format: ImportFormatId;
  formatName: string;
  opts: ImportOptions;
  constructor(format: ImportFormatId, formatName: string, opts: ImportOptions = {}) {
    this.format = format;
    this.formatName = formatName;
    this.opts = opts;
  }

  item(category: CategoryId, title: string): Item {
    const it = newItem(category, "", this.opts.userId);
    it.title = title.trim() || "Untitled";
    return it;
  }

  add(item: Item, vault?: string) {
    if (!item.title.trim()) item.title = "Untitled";
    this.items.push(vault ? { item, vault } : { item });
  }

  skip(title: string, message: string) {
    this.skipped.push({ title: title || "Untitled", message });
  }

  warn(title: string, message: string) {
    this.warnings.push({ title: title || "Untitled", message });
  }

  vault(key: string, name: string, o: { description?: string; personal?: boolean } = {}): SourceVault {
    let v = this.vaults.find((x) => x.key === key);
    if (!v) {
      v = { key, name: name.trim() || "Imported", description: o.description ?? "", personal: !!o.personal };
      this.vaults.push(v);
    }
    return v;
  }

  /** Registers an attachment and returns the FileRef-like value for a file field. */
  file(name: string, size: number, read: () => Promise<Uint8Array<ArrayBuffer>>, mime = mimeOf(name)): Field["file"] {
    const key = newId();
    this.files[key] = { key, name, size, mime, read };
    // the digest is set when the file is uploaded
    return { fileId: PENDING_FILE_PREFIX + key, name, size, mime, sha256: "" };
  }

  result(): ImportResult {
    return { format: this.format, formatName: this.formatName, vaults: this.vaults, items: this.items, files: this.files, skipped: this.skipped, warnings: this.warnings };
  }
}

// ───────────────────────────── fields ─────────────────────────────

const lc = (s: string) => s.trim().toLowerCase();

export function findSection(item: Item, title: string): Section | undefined {
  return title ? item.sections.find((s) => lc(s.title) === lc(title)) : item.sections[0];
}

export function ensureSection(item: Item, title: string): Section {
  let s = findSection(item, title);
  if (!s) {
    s = { id: newId(), title, fields: [] };
    item.sections.push(s);
  }
  return s;
}

/** The template field with this label (in `section` when given), if the category has one. */
export function templateField(item: Item, label: string, section?: string): Field | undefined {
  const l = lc(label);
  const secs = section === undefined ? item.sections : item.sections.filter((s) => lc(s.title) === lc(section));
  for (const s of secs) {
    const f = s.fields.find((x) => lc(x.label) === l && !x.value && !x.file && !x.address?.street);
    if (f) return f;
  }
  for (const s of secs) {
    const f = s.fields.find((x) => lc(x.label) === l);
    if (f) return f;
  }
  return undefined;
}

export const fieldByPurpose = (item: Pick<Item, "sections">, purpose: "USERNAME" | "PASSWORD") => item.sections.flatMap((s) => s.fields).find((f) => f.purpose === purpose);

/** Sets a template field's value; returns false when the category has no such field. */
export function setField(item: Item, label: string, value: string | undefined | null, section?: string): boolean {
  const v = (value ?? "").toString();
  if (!v.trim()) return true;
  const f = templateField(item, label, section);
  if (!f) return false;
  if (f.type === "address") f.address = parseAddressText(v);
  else if (f.type === "menu" && f.options && !f.options.includes(v)) {
    const match = f.options.find((o) => lc(o) === lc(v));
    f.value = match ?? v;
    if (!match) f.options = [...f.options, v];
  } else f.value = f.type === "date" ? toDate(v) || v : f.type === "monthYear" ? toMonthYear(v) || v : v;
  return true;
}

export function setUsername(item: Item, v: string | undefined | null) {
  if (!v) return;
  const f = fieldByPurpose(item, "USERNAME");
  if (f && !f.value) f.value = v;
  else if (!f || f.value !== v) addField(item, { label: "username", value: v });
}

export function setPassword(item: Item, v: string | undefined | null) {
  if (!v) return;
  const f = fieldByPurpose(item, "PASSWORD");
  if (f && !f.value) f.value = v;
  else if (!f || f.value !== v) addField(item, { label: "password", value: v, type: "concealed" });
}

export interface NewField {
  label: string;
  value: string;
  type?: FieldType;
  section?: string;
  address?: Address;
  file?: Field["file"];
  options?: string[];
}

/** Adds a custom field (to the section with this title, created when missing; "" = the main section). */
export function addField(item: Item, f: NewField): Field {
  const type: FieldType = f.type ?? (f.value.includes("\n") ? "multiline" : "text");
  const field: Field = { id: newId(), type, label: f.label.trim() || "field", value: f.value };
  if (f.address) field.address = f.address;
  if (f.file) field.file = f.file;
  if (f.options) field.options = f.options;
  if (type === "date") field.value = toDate(f.value) || f.value;
  if (type === "monthYear") field.value = toMonthYear(f.value) || f.value;
  ensureSection(item, f.section ?? "").fields.push(field);
  return field;
}

/** Sets the template field when there is one, else adds a custom field. Empty values are ignored. */
export function put(item: Item, label: string, value: string | undefined | null, o: Omit<NewField, "label" | "value"> = {}) {
  const v = (value ?? "").toString();
  if (!v.trim()) return;
  if (setField(item, label, v, o.section)) return;
  addField(item, { ...o, label, value: v });
}

export function addOtp(item: Item, value: string | undefined | null, label = "one-time password", section?: string) {
  const v = (value ?? "").trim();
  if (!v) return;
  if (/^steam:\/\//i.test(v)) {
    addField(item, { label: "Steam Guard secret", value: v.replace(/^steam:\/\//i, ""), type: "concealed", section });
    return;
  }
  addField(item, { label, value: v, type: "otp", section });
}

export function addUrls(item: Item, urls: (string | { url: string; label?: string } | null | undefined)[]) {
  const seen = new Set(item.websites.map((w) => w.url).filter(Boolean));
  const list = urls
    .map((u) => (typeof u === "string" ? { url: u } : u))
    .filter((u): u is { url: string; label?: string } => !!u && !!u.url?.trim());
  for (const u of list) {
    const url = normalizeUrl(u.url.trim());
    if (seen.has(url)) continue;
    seen.add(url);
    const empty = item.websites.find((w) => !w.url);
    if (empty) {
      empty.url = url;
      if (u.label) empty.label = u.label;
    } else item.websites.push({ ...newWebsite(url), label: u.label || "website" });
  }
}

export function appendNotes(item: Item, text: string | undefined | null) {
  const t = (text ?? "").trim();
  if (!t) return;
  item.notes = item.notes ? `${item.notes}\n\n${t}` : t;
}

export function setTags(item: Item, tags: (string | undefined | null)[]) {
  item.tags = [...new Set([...item.tags, ...tags.map((t) => (t ?? "").trim().replace(/\\/g, "/").replace(/\/+$/, "")).filter(Boolean)])];
}

export function setTimes(item: Item, created?: number | null, updated?: number | null) {
  const ok = (n?: number | null): n is number => !!n && Number.isFinite(n) && n > 0;
  if (ok(created)) item.createdAt = created;
  if (ok(updated)) item.updatedAt = updated;
  else if (ok(created)) item.updatedAt = created;
  if (item.updatedAt < item.createdAt) item.updatedAt = item.createdAt;
}

/** Seconds or milliseconds since the epoch, or an ISO/date string → milliseconds. */
export function toMillis(v: unknown): number | null {
  if (v === null || v === undefined || v === "") return null;
  if (typeof v === "number" || /^\d+(\.\d+)?$/.test(String(v))) {
    const n = Number(v);
    if (!Number.isFinite(n) || n <= 0) return null;
    return n < 1e11 ? Math.round(n * 1000) : n < 1e14 ? Math.round(n) : Math.round(n / 1000); // s, ms or µs
  }
  const t = Date.parse(String(v));
  return Number.isFinite(t) ? t : null;
}

const pad = (n: number) => String(n).padStart(2, "0");

/** → YYYY-MM-DD (accepts ISO dates, epoch seconds/ms, DD/MM/YYYY is ambiguous so MM/DD/YYYY is assumed). */
export function toDate(v: unknown): string {
  if (v === null || v === undefined || v === "") return "";
  const s = String(v).trim();
  let m = /^(\d{4})-(\d{1,2})-(\d{1,2})/.exec(s);
  if (m) return `${m[1]}-${pad(+m[2])}-${pad(+m[3])}`;
  m = /^(\d{1,2})[/.](\d{1,2})[/.](\d{4})$/.exec(s);
  if (m) return `${m[3]}-${pad(+m[1])}-${pad(+m[2])}`;
  const ms = toMillis(s);
  if (ms) {
    const d = new Date(ms);
    return `${d.getUTCFullYear()}-${pad(d.getUTCMonth() + 1)}-${pad(d.getUTCDate())}`;
  }
  return "";
}

/** → YYYY-MM from "MM/YY", "MM/YYYY", "YYYY-MM", "YYYYMM" (1Password), month + year. */
export function toMonthYear(v: unknown, year?: unknown): string {
  if (year !== undefined && year !== null && year !== "") {
    const mo = parseInt(String(v), 10);
    let y = parseInt(String(year), 10);
    if (!mo || !y) return "";
    if (y < 100) y += 2000;
    return `${y}-${pad(mo)}`;
  }
  if (v === null || v === undefined || v === "") return "";
  const s = String(v).trim();
  let m = /^(\d{4})-(\d{1,2})(-\d{1,2})?$/.exec(s);
  if (m) return `${m[1]}-${pad(+m[2])}`;
  m = /^(\d{4})(\d{2})$/.exec(s);
  if (m) return `${m[1]}-${m[2]}`;
  m = /^(\d{1,2})\s*[/-]\s*(\d{2}|\d{4})$/.exec(s);
  if (m) return `${m[2].length === 2 ? "20" + m[2] : m[2]}-${pad(+m[1])}`;
  return "";
}

const CARD_TYPE_NAMES: [RegExp, string][] = [
  [/^visa/i, "Visa"],
  [/^(master ?card|mc|mastercard)/i, "Mastercard"],
  [/^(amex|american ?express)/i, "American Express"],
  [/^discover/i, "Discover"],
  [/^diners/i, "Diners Club"],
  [/^jcb/i, "JCB"],
  [/^(unionpay|union pay|china ?union)/i, "UnionPay"],
  [/^maestro/i, "Maestro"],
  [/^rupay/i, "RuPay"],
];

export function cardTypeName(brand: string | undefined | null, number?: string): string {
  const b = (brand ?? "").trim();
  for (const [re, name] of CARD_TYPE_NAMES) if (re.test(b)) return name;
  if (b) return b;
  return number ? (detectCardType(number) ?? "") : "";
}

/** Freeform address text → Address (best effort: first line street, then "city, state zip", country). */
export function parseAddressText(t: string): Address {
  const lines = t.split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
  if (lines.length <= 1) return { street: t.trim(), city: "", state: "", zip: "", country: "" };
  return { street: lines[0], city: lines[1] ?? "", state: "", zip: "", country: lines.slice(2).join(", ") };
}

export const emptyAddress = (): Address => ({ street: "", city: "", state: "", zip: "", country: "" });

export function setAddress(item: Item, label: string, a: Partial<Address>, section?: string) {
  const addr: Address = { ...emptyAddress(), ...Object.fromEntries(Object.entries(a).map(([k, v]) => [k, (v ?? "").toString().trim()])) };
  if (Object.values(addr).every((v) => !v)) return;
  const f = templateField(item, label, section);
  if (f && f.type === "address") f.address = addr;
  else addField(item, { label, value: "", type: "address", address: addr, section });
}

// ───────────────────────────── text / CSV ─────────────────────────────

export function textOf(bytes: Uint8Array): string {
  // UTF-16 with BOM (some Windows exports)
  if (bytes[0] === 0xff && bytes[1] === 0xfe) return new TextDecoder("utf-16le").decode(bytes.subarray(2));
  if (bytes[0] === 0xfe && bytes[1] === 0xff) return new TextDecoder("utf-16be").decode(bytes.subarray(2));
  return fromUtf8(bytes).replace(/^﻿/, "");
}

export interface CsvTable {
  header: string[];
  rows: Record<string, string>[];
  /** the raw rows after the header */
  raw: string[][];
}

/** Parses CSV with a header row; header names are lower-cased and trimmed. */
export function csvTable(text: string): CsvTable {
  const all = parseCsv(text);
  const header = (all[0] ?? []).map((h) => h.trim().toLowerCase());
  const raw = all.slice(1);
  const rows = raw.map((r) => Object.fromEntries(header.map((h, i) => [h, (r[i] ?? "").trim()])));
  return { header, rows, raw };
}

export const pick = (row: Record<string, string>, ...names: string[]) => {
  for (const n of names) {
    const v = row[n];
    if (v !== undefined && v !== "") return v;
  }
  return "";
};

export const truthy = (v: unknown) => v === true || v === 1 || /^(1|true|yes|y|on)$/i.test(String(v ?? "").trim());

export function hostTitle(url: string): string {
  const u = url.trim();
  if (!u) return "";
  try {
    return new URL(/^[a-z][a-z0-9+.-]*:\/\//i.test(u) ? u : `https://${u}`).hostname.replace(/^www\./, "") || u;
  } catch {
    return u;
  }
}

const MIME: Record<string, string> = {
  pdf: "application/pdf",
  txt: "text/plain",
  md: "text/markdown",
  csv: "text/csv",
  json: "application/json",
  xml: "application/xml",
  html: "text/html",
  png: "image/png",
  jpg: "image/jpeg",
  jpeg: "image/jpeg",
  gif: "image/gif",
  webp: "image/webp",
  svg: "image/svg+xml",
  heic: "image/heic",
  zip: "application/zip",
  doc: "application/msword",
  docx: "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
  xls: "application/vnd.ms-excel",
  xlsx: "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
  pem: "application/x-pem-file",
};

export function mimeOf(name: string): string {
  const ext = /\.([a-z0-9]+)$/i.exec(name)?.[1]?.toLowerCase() ?? "";
  return MIME[ext] ?? "application/octet-stream";
}

/** Base64 (standard or url-safe, padded or not) → bytes, or null when it isn't valid base64. */
export function b64Bytes(s: string): Uint8Array<ArrayBuffer> | null {
  try {
    const clean = s.replace(/\s/g, "").replace(/-/g, "+").replace(/_/g, "/");
    const bin = atob(clean + "===".slice((clean.length + 3) % 4));
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  } catch {
    return null;
  }
}

/** "key: value" lines (LastPass typed notes, Bitwarden CSV custom fields). Lines without ":" continue the previous value. */
export function keyValueLines(text: string): [string, string][] {
  const out: [string, string][] = [];
  for (const line of text.split(/\r?\n/)) {
    const m = /^([^:]{1,80}):\s?(.*)$/.exec(line);
    if (m) out.push([m[1].trim(), m[2]]);
    else if (out.length) out[out.length - 1][1] += "\n" + line;
  }
  return out;
}

export function parseJson(text: string): unknown {
  try {
    return JSON.parse(text);
  } catch {
    return undefined;
  }
}

// ───────────────────────────── logins from flat rows ─────────────────────────────

export interface LoginRow {
  title?: string;
  urls?: (string | null | undefined)[];
  username?: string;
  password?: string;
  otp?: string;
  notes?: string;
  tags?: (string | null | undefined)[];
  favorite?: boolean;
  archived?: boolean;
  created?: number | null;
  updated?: number | null;
}

/**
 * The usual "title, url, username, password, notes" row → a Login (or a Secure Note when it only has notes).
 * Returns null for an empty row.
 */
export function loginFromRow(b: ResultBuilder, r: LoginRow): Item | null {
  const urls = (r.urls ?? []).flatMap((u) => (u ?? "").split(/\s*[\n,]\s*/)).map((u) => u.trim()).filter(Boolean);
  const has = (s?: string) => !!s && !!s.trim();
  if (!has(r.title) && !urls.length && !has(r.username) && !has(r.password) && !has(r.notes) && !has(r.otp)) return null;
  const noteOnly = !urls.length && !has(r.username) && !has(r.password) && !has(r.otp);
  const item = b.item(noteOnly ? "SECURE_NOTE" : "LOGIN", r.title?.trim() || hostTitle(urls[0] ?? "") || r.username || "Untitled");
  if (!noteOnly) {
    setUsername(item, r.username?.trim());
    setPassword(item, r.password);
    addOtp(item, r.otp);
    item.websites = item.websites.filter((w) => w.url);
    addUrls(item, urls);
  }
  item.notes = r.notes ?? "";
  setTags(item, r.tags ?? []);
  item.favorite = !!r.favorite;
  setTimes(item, r.created, r.updated);
  if (r.archived) item.archivedAt = item.updatedAt;
  return item;
}
