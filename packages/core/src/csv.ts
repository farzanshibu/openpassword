import { newId } from "./crypto.ts";
import { allFields, getOtpField, getPassword, getUsername, newItem, newWebsite, normalizeUrl } from "./items.ts";
import type { CategoryId, Item } from "./types.ts";

/** RFC 4180 CSV parser (quotes, escaped quotes, CRLF, newlines inside quotes). */
export function parseCsv(text: string): string[][] {
  const rows: string[][] = [];
  let row: string[] = [];
  let field = "";
  let q = false;
  const s = text.replace(/^﻿/, "");
  for (let i = 0; i < s.length; i++) {
    const c = s[i];
    if (q) {
      if (c === '"') {
        if (s[i + 1] === '"') {
          field += '"';
          i++;
        } else q = false;
      } else field += c;
    } else if (c === '"') q = true;
    else if (c === ",") {
      row.push(field);
      field = "";
    } else if (c === "\n" || c === "\r") {
      if (c === "\r" && s[i + 1] === "\n") i++;
      row.push(field);
      if (row.some((v) => v !== "")) rows.push(row);
      row = [];
      field = "";
    } else field += c;
  }
  row.push(field);
  if (row.some((v) => v !== "")) rows.push(row);
  return rows;
}

const esc = (v: string) => (/[",\n\r]/.test(v) ? `"${v.replace(/"/g, '""')}"` : v);

export function toCsv(rows: string[][]): string {
  return rows.map((r) => r.map(esc).join(",")).join("\r\n") + "\r\n";
}

const COLS = {
  title: ["title", "name", "account", "item name"],
  url: ["url", "website", "login_uri", "uri", "web site", "login url", "urls"],
  username: ["username", "login_username", "user name", "login", "email", "user"],
  password: ["password", "login_password", "pass"],
  otp: ["otpauth", "otp", "totp", "login_totp", "one-time password", "2fa"],
  notes: ["notes", "note", "comments", "extra"],
  tags: ["tags", "folder", "grouping", "group", "category"],
  favorite: ["favorite", "fav", "favourite"],
  archived: ["archived"],
};

export interface CsvImportResult {
  items: Item[];
  skipped: number;
  format: string;
}

/**
 * Import logins from a CSV export of most password managers and browsers
 * (OpenPassword, 1Password, Bitwarden, LastPass, Dashlane, Chrome, Edge, Firefox, Safari, Proton Pass…).
 */
export function importCsv(text: string, vaultId: string, userId?: string): CsvImportResult {
  const rows = parseCsv(text);
  if (rows.length < 2) return { items: [], skipped: 0, format: "empty" };
  const header = rows[0].map((h) => h.trim().toLowerCase());
  const col = (names: string[]) => header.findIndex((h) => names.includes(h));
  const idx = Object.fromEntries(Object.entries(COLS).map(([k, v]) => [k, col(v)])) as Record<keyof typeof COLS, number>;
  const format = header.includes("login_uri") ? "Bitwarden" : header.includes("otpauth") ? "1Password / OpenPassword" : header.includes("grouping") ? "LastPass" : "Generic";
  const items: Item[] = [];
  let skipped = 0;
  for (const r of rows.slice(1)) {
    const get = (k: keyof typeof COLS) => (idx[k] >= 0 ? (r[idx[k]] ?? "").trim() : "");
    const title = get("title");
    const url = get("url");
    const username = get("username");
    const password = get("password");
    const notes = get("notes");
    if (!title && !url && !username && !password && !notes) {
      skipped++;
      continue;
    }
    const category: CategoryId = !username && !password && !url && notes ? "SECURE_NOTE" : "LOGIN";
    const item = newItem(category, vaultId, userId);
    item.title = title || (url ? url.replace(/^https?:\/\//, "").split("/")[0] : "Imported item");
    item.notes = notes;
    if (category === "LOGIN") {
      const main = item.sections[0];
      main.fields.find((f) => f.purpose === "USERNAME")!.value = username;
      main.fields.find((f) => f.purpose === "PASSWORD")!.value = password;
      const otp = get("otp");
      if (otp) main.fields.push({ id: newId(), type: "otp", label: "one-time password", value: otp });
      item.websites = url
        ? url.split(/[\s,]+/).filter(Boolean).map((u) => newWebsite(normalizeUrl(u)))
        : [];
    }
    const tags = get("tags");
    if (tags) item.tags = [...new Set(tags.split(/[;,]/).map((t) => t.trim().replace(/\\/g, "/")).filter(Boolean))];
    item.favorite = /^(1|true|yes)$/i.test(get("favorite"));
    if (/^(1|true|yes)$/i.test(get("archived"))) item.archivedAt = Date.now();
    items.push(item);
  }
  return { items, skipped, format };
}

export function exportCsv(items: Item[]): string {
  const rows = [["Title", "Url", "Username", "Password", "OTPAuth", "Favorite", "Archived", "Tags", "Notes", "Category"]];
  for (const i of items) {
    rows.push([
      i.title,
      i.websites.map((w) => w.url).filter(Boolean).join(","),
      getUsername(i),
      getPassword(i),
      getOtpField(i)?.value ?? "",
      String(i.favorite),
      String(Boolean(i.archivedAt)),
      i.tags.join(";"),
      [i.notes, ...allFields(i).filter((f) => f.value && !f.purpose && f.type !== "otp").map((f) => `${f.label}: ${f.value}`)]
        .filter(Boolean)
        .join("\n"),
      i.category,
    ]);
  }
  return toCsv(rows);
}
