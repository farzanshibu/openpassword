/**
 * Proton Pass exports (proton.me/support/pass-export):
 *  - ZIP with "Proton Pass/data.json" (unencrypted), or data.json on its own:
 *    { version, userId, encrypted: false, vaults: { <shareId>: { name, description, items: [{ itemId, state,
 *      createTime, modifyTime, pinned, aliasEmail, data: { type, metadata: { name, note }, extraFields: [{ fieldName,
 *      type: text|hidden|totp, data: { content } }], content: {…} } }] } } }
 *    item types: login, note, alias, creditCard, identity
 *  - PGP-encrypted exports (data.pgp) can't be read here
 *  - CSV: type,name,url,email,username,password,note,totp,createTime,modifyTime,vault
 */
import type { Item } from "../types.ts";
import { ResultBuilder, addField, addOtp, addUrls, cardTypeName, csvTable, loginFromRow, put, setAddress, setPassword, setTimes, setUsername, textOf, toMillis, toMonthYear } from "./build.ts";
import { ImportError, type ImportFile, type ImportOptions, type ImportResult } from "./types.ts";
import { isZip, readZip } from "./zip.ts";
import { t } from "../i18n/index.ts";

interface PpExtraField {
  fieldName?: string;
  type?: string;
  data?: { content?: string; totpUri?: string };
}
interface PpItem {
  itemId?: string;
  state?: number;
  createTime?: number;
  modifyTime?: number;
  pinned?: boolean;
  aliasEmail?: string | null;
  data?: {
    type?: string;
    metadata?: { name?: string; note?: string };
    extraFields?: PpExtraField[];
    content?: Record<string, unknown>;
  };
}
interface PpExport {
  version?: string;
  encrypted?: boolean;
  userId?: string;
  vaults?: Record<string, { name?: string; description?: string; items?: PpItem[] }>;
}

export function isProtonJson(v: unknown): v is PpExport {
  if (!v || typeof v !== "object") return false;
  const o = v as PpExport;
  return !!o.vaults && typeof o.vaults === "object" && !Array.isArray(o.vaults) && ("userId" in o || "encrypted" in o);
}

const str = (v: unknown) => (typeof v === "string" ? v : v === null || v === undefined ? "" : String(v));

export async function importProtonJson(file: ImportFile, opts: ImportOptions = {}): Promise<ImportResult> {
  let text: string | null = null;
  if (isZip(file.bytes)) {
    const entries = readZip(file.bytes);
    const json = entries.find((e) => /(^|\/)data\.json$/i.test(e.name));
    if (!json) {
      if (entries.some((e) => /\.pgp$/i.test(e.name))) throw new ImportError(t("This Proton Pass export is encrypted with PGP, which OpenPassword can't read. In Proton Pass, export again without encryption (or choose CSV)."), "encrypted");
      throw new ImportError(t("This ZIP file has no Proton Pass data.json."));
    }
    text = await json.text();
  } else {
    text = textOf(file.bytes);
    if (/^-----BEGIN PGP MESSAGE-----/.test(text.trim())) throw new ImportError(t("This Proton Pass export is encrypted with PGP, which OpenPassword can't read. In Proton Pass, export again without encryption (or choose CSV)."), "encrypted");
  }
  let data: PpExport;
  try {
    data = JSON.parse(text) as PpExport;
  } catch {
    throw new ImportError(t("This file isn't valid JSON."));
  }
  if (!isProtonJson(data)) throw new ImportError(t("This doesn't look like a Proton Pass JSON export."));
  if (data.encrypted) throw new ImportError(t("This Proton Pass export is encrypted, which OpenPassword can't read. Export again without encryption."), "encrypted");
  const b = new ResultBuilder("proton-pass-json", "Proton Pass (JSON)", opts);
  let first = true;
  for (const [shareId, v] of Object.entries(data.vaults ?? {})) {
    b.vault(shareId, v.name ?? "Vault", { description: v.description ?? "", personal: first });
    first = false;
    for (const pi of v.items ?? []) {
      const item = convert(b, pi);
      if (item) b.add(item, shareId);
    }
  }
  return b.result();
}

function convert(b: ResultBuilder, pi: PpItem): Item | null {
  const d = pi.data ?? {};
  const title = d.metadata?.name?.trim() || "Untitled";
  const c = (d.content ?? {}) as Record<string, unknown>;
  let item: Item;
  switch (d.type) {
    case "login": {
      item = b.item("LOGIN", title);
      const email = str(c.itemEmail);
      const username = str(c.itemUsername) || str(c.username);
      setUsername(item, username || email);
      if (username && email) addField(item, { label: "email", value: email, type: "email" });
      setPassword(item, str(c.password));
      addOtp(item, str(c.totpUri));
      item.websites = item.websites.filter((w) => w.url);
      addUrls(item, Array.isArray(c.urls) ? (c.urls as unknown[]).map(str) : []);
      const passkeys = Array.isArray(c.passkeys) ? c.passkeys : [];
      if (passkeys.length) b.warn(title, t("Has a passkey: Proton Pass exports don't include passkeys in a form OpenPassword can import."));
      break;
    }
    case "note":
      item = b.item("SECURE_NOTE", title);
      break;
    case "alias":
      item = b.item("LOGIN", title);
      setUsername(item, pi.aliasEmail ?? "");
      item.websites = item.websites.filter((w) => w.url);
      b.warn(title, t("Is a Proton hide-my-email alias: imported as a login with the alias address (the alias itself stays in Proton)."));
      break;
    case "creditCard": {
      item = b.item("CREDIT_CARD", title);
      put(item, "cardholder name", str(c.cardholderName));
      put(item, "number", str(c.number));
      put(item, "type", cardTypeName("", str(c.number)));
      put(item, "verification number", str(c.verificationCode));
      put(item, "expiry date", toMonthYear(str(c.expirationDate)));
      put(item, "PIN", str(c.pin));
      break;
    }
    case "identity": {
      item = b.item("IDENTITY", title);
      put(item, "first name", str(c.firstName));
      put(item, "initial", str(c.middleName));
      put(item, "last name", str(c.lastName));
      put(item, "birth date", str(c.birthdate));
      put(item, "sex", str(c.gender));
      put(item, "email", str(c.email));
      put(item, "default phone", str(c.phoneNumber));
      put(item, "company", str(c.company));
      put(item, "job title", str(c.jobTitle));
      put(item, "website", str(c.website));
      setAddress(item, "address", { street: [str(c.streetAddress), str(c.floor)].filter(Boolean).join(", "), city: str(c.city), state: str(c.stateOrProvince), zip: str(c.zipOrPostalCode), country: str(c.countryOrRegion) });
      const known = new Set(["fullName", "firstName", "middleName", "lastName", "birthdate", "gender", "email", "phoneNumber", "company", "jobTitle", "website", "streetAddress", "floor", "city", "stateOrProvince", "zipOrPostalCode", "countryOrRegion"]);
      for (const [k, v] of Object.entries(c)) {
        if (known.has(k) || typeof v !== "string" || !v) continue;
        addField(item, { label: k.replace(/([A-Z])/g, " $1").toLowerCase(), value: v, section: "More" });
      }
      break;
    }
    default:
      b.skip(title, t("Proton Pass item type \"{value}\" isn't supported.", { value: d.type ?? "?" }));
      return null;
  }
  item.notes = d.metadata?.note ?? "";
  for (const f of d.extraFields ?? []) {
    const value = f.data?.content ?? f.data?.totpUri ?? "";
    if (!value) continue;
    if (f.type === "totp") addOtp(item, value, f.fieldName || "one-time password", "Custom fields");
    else addField(item, { label: f.fieldName || "field", value, type: f.type === "hidden" ? "concealed" : undefined, section: "Custom fields" });
  }
  item.favorite = !!pi.pinned;
  setTimes(item, toMillis(pi.createTime), toMillis(pi.modifyTime));
  if (pi.state === 2) item.trashedAt = Date.now(); // lands in Recently Deleted now (an old date would be purged right away)
  return item;
}

export async function importProtonCsv(file: ImportFile, opts: ImportOptions = {}): Promise<ImportResult> {
  const tbl = csvTable(textOf(file.bytes));
  if (!tbl.header.includes("type") || !tbl.header.includes("name") || !tbl.header.includes("vault")) throw new ImportError(t("This doesn't look like a Proton Pass CSV export (expected type, name, url, email, username, password, note, totp, createTime, modifyTime, vault)."));
  const b = new ResultBuilder("proton-pass-csv", "Proton Pass (CSV)", opts);
  tbl.rows.forEach((r, i) => {
    const type = (r.type || "login").toLowerCase();
    let item: Item | null;
    if (type === "note") {
      item = b.item("SECURE_NOTE", r.name || "Secure Note");
      item.notes = r.note ?? "";
    } else if (type === "login" || type === "alias") {
      item = loginFromRow(b, { title: r.name, urls: [r.url], username: r.username || r.email, password: r.password, otp: r.totp, notes: r.note, created: toMillis(r.createtime), updated: toMillis(r.modifytime) });
      if (item && r.username && r.email) addField(item, { label: "email", value: r.email, type: "email" });
    } else {
      b.skip(r.name || `Row ${i + 2}`, t("Proton Pass CSV exports don't include {type} details: export as JSON to bring them over.", { type }));
      return;
    }
    if (!item) return b.skip(`Row ${i + 2}`, t("Empty row"));
    if (r.vault) {
      b.vault(r.vault, r.vault, { personal: b.vaults.length === 0 });
      b.add(item, r.vault);
    } else b.add(item);
  });
  return b.result();
}
