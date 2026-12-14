/**
 * LastPass CSV: url,username,password,totp,extra,name,grouping,fav
 *
 * Secure notes have the url "http://sn"; typed notes (credit cards, bank accounts, addresses…) keep their
 * fields in `extra` as "NoteType:Credit Card\nName on Card:…\n…\nNotes:…".
 */
import type { Address, CategoryId, Item } from "../types.ts";
import { ResultBuilder, addField, appendNotes, cardTypeName, csvTable, keyValueLines, loginFromRow, put, setAddress, setTags, textOf, truthy } from "./build.ts";
import { ImportError, type ImportFile, type ImportOptions, type ImportResult } from "./types.ts";
import { t } from "../i18n/index.ts";

const MONTHS = ["january", "february", "march", "april", "may", "june", "july", "august", "september", "october", "november", "december"];

/** LastPass dates: "January,2025" or "January,5,2025" (month names), or anything toDate understands. */
export function lastPassDate(v: string, monthOnly = false): string {
  const parts = v.split(",").map((p) => p.trim());
  const mi = MONTHS.indexOf((parts[0] ?? "").toLowerCase());
  if (mi < 0) return v.trim();
  const year = parts[parts.length - 1];
  if (!/^\d{4}$/.test(year ?? "")) return "";
  const mm = String(mi + 1).padStart(2, "0");
  if (monthOnly || parts.length === 2) return `${year}-${mm}`;
  return `${year}-${mm}-${String(parseInt(parts[1], 10) || 1).padStart(2, "0")}`;
}

interface NoteMap {
  category: CategoryId;
  fields: Record<string, [label: string, section?: string]>;
}

const NOTE_TYPES: Record<string, NoteMap> = {
  "credit card": {
    category: "CREDIT_CARD",
    fields: { "name on card": ["cardholder name"], type: ["type"], number: ["number"], "security code": ["verification number"], "start date": ["valid from"], "expiration date": ["expiry date"] },
  },
  "bank account": {
    category: "BANK_ACCOUNT",
    fields: { "bank name": ["bank name"], "account type": ["type"], "routing number": ["routing number"], "account number": ["account number"], "swift code": ["SWIFT"], "iban number": ["IBAN"], pin: ["PIN"], "branch phone": ["phone"] },
  },
  "driver's license": {
    category: "DRIVER_LICENSE",
    fields: { number: ["number"], "expiration date": ["expiry date"], "license class": ["license class"], name: ["full name"], state: ["state"], country: ["country"], "date of birth": ["date of birth"], sex: ["sex"], height: ["height"] },
  },
  passport: {
    category: "PASSPORT",
    fields: { type: ["type"], name: ["full name"], country: ["issuing country"], number: ["number"], sex: ["sex"], nationality: ["nationality"], "issuing authority": ["issuing authority"], "date of birth": ["date of birth"], "issued date": ["issued on"], "expiration date": ["expiry date"] },
  },
  "social security": { category: "SOCIAL_SECURITY_NUMBER", fields: { name: ["name"], number: ["number"] } },
  server: { category: "SERVER", fields: { hostname: ["URL"], username: ["username"], password: ["password"] } },
  database: {
    category: "DATABASE",
    fields: { type: ["type"], hostname: ["server"], port: ["port"], database: ["database"], username: ["username"], password: ["password"], sid: ["SID"], alias: ["alias"] },
  },
  "email account": {
    category: "EMAIL_ACCOUNT",
    fields: { username: ["username"], password: ["password"], server: ["server"], port: ["port number", ""], type: ["type"], "smtp server": ["SMTP server", "SMTP"], "smtp port": ["port number", "SMTP"] },
  },
  "wi-fi password": {
    category: "WIRELESS_ROUTER",
    fields: { ssid: ["network name"], password: ["wireless network password"], authentication: ["wireless security"] },
  },
  "software license": {
    category: "SOFTWARE_LICENSE",
    fields: { "license key": ["license key"], licensee: ["licensed to"], version: ["version"], publisher: ["publisher"], "support email": ["support email"], website: ["website"], price: ["retail price"], "purchase date": ["purchase date"], "order number": ["order number"] },
  },
  membership: {
    category: "MEMBERSHIP",
    fields: { organization: ["group"], "membership number": ["member ID"], "member name": ["member name"], "start date": ["member since"], "expiration date": ["expiry date"], telephone: ["telephone"] },
  },
  "ssh key": { category: "SSH_KEY", fields: { "private key": ["private key"] } },
  address: {
    category: "IDENTITY",
    fields: {
      "first name": ["first name"],
      "middle name": ["initial"],
      "last name": ["last name"],
      username: ["username"],
      gender: ["sex"],
      birthday: ["birth date"],
      company: ["company"],
      "email address": ["email"],
      phone: ["default phone"],
      "evening phone": ["home"],
      "mobile phone": ["cell"],
    },
  },
};

const ADDRESS_KEYS: Record<string, keyof Address> = {
  "address 1": "street",
  address: "street",
  "city / town": "city",
  state: "state",
  "zip / postal code": "zip",
  country: "country",
};

function typedNote(b: ResultBuilder, title: string, noteType: string, pairs: [string, string][]): Item {
  const map = NOTE_TYPES[noteType.toLowerCase()];
  const item = b.item(map?.category ?? "SECURE_NOTE", title);
  const addr: Record<string, string> = {};
  const extraAddr: string[] = [];
  for (const [k, v] of pairs) {
    const key = k.toLowerCase();
    if (key === "notetype" || key === "language") continue;
    if (key === "notes") {
      appendNotes(item, v);
      continue;
    }
    if (!v.trim() || v.trim() === ",") continue;
    const licenseOwn = map?.category === "DRIVER_LICENSE" && (key === "state" || key === "country");
    if (map && !licenseOwn && (map.category === "IDENTITY" || map.category === "DRIVER_LICENSE") && (ADDRESS_KEYS[key] || /^address [23]$/.test(key) || key === "county")) {
      if (ADDRESS_KEYS[key]) addr[ADDRESS_KEYS[key]] = (addr[ADDRESS_KEYS[key]] ? addr[ADDRESS_KEYS[key]] + ", " : "") + v.trim();
      else extraAddr.push(v.trim());
      continue;
    }
    const target = map?.fields[key];
    let value = v;
    if (/date|birthday/.test(key)) value = lastPassDate(v, target?.[0] === "expiry date" && map?.category === "CREDIT_CARD") || lastPassDate(v);
    if (key === "type" && map?.category === "CREDIT_CARD") value = cardTypeName(v);
    if (target) put(item, target[0], value, { section: target[1] || undefined, type: /password|pin|security code|number$/.test(key) && key !== "phone" ? "concealed" : undefined });
    else addField(item, { label: k, value, type: /password|passphrase|pin\b|private key/i.test(k) ? "concealed" : undefined, section: map ? "More" : "" });
  }
  if (extraAddr.length) addr.street = [addr.street, ...extraAddr].filter(Boolean).join(", ");
  if (Object.keys(addr).length) setAddress(item, "address", addr);
  if (!map) b.warn(title, t("LastPass note type \"{noteType}\" has no matching category: imported as a Secure Note with its fields.", { noteType }));
  return item;
}

export async function importLastPassCsv(file: ImportFile, opts: ImportOptions = {}): Promise<ImportResult> {
  const tbl = csvTable(textOf(file.bytes));
  if (!tbl.header.includes("grouping") || !tbl.header.includes("extra")) throw new ImportError(t("This doesn't look like a LastPass CSV export (expected url, username, password, extra, name, grouping, fav)."));
  const b = new ResultBuilder("lastpass-csv", "LastPass (CSV)", opts);
  tbl.rows.forEach((r, i) => {
    const title = r.name || "";
    const folder = (r.grouping || "").replace(/\\/g, "/");
    const favorite = truthy(r.fav);
    let item: Item | null;
    if (r.url === "http://sn" || r.url === "https://sn") {
      const extra = r.extra ?? "";
      const m = /^NoteType:(.*)$/m.exec(extra.split(/\r?\n/)[0] ?? "");
      if (m) item = typedNote(b, title, m[1].trim(), keyValueLines(extra));
      else {
        item = b.item("SECURE_NOTE", title || "Secure Note");
        item.notes = extra;
      }
    } else {
      item = loginFromRow(b, { title, urls: r.url && r.url !== "http://" ? [r.url] : [], username: r.username, password: r.password, otp: r.totp, notes: r.extra });
    }
    if (!item) return b.skip(`Row ${i + 2}`, t("Empty row"));
    setTags(item, [folder]);
    item.favorite = favorite;
    b.add(item);
  });
  return b.result();
}
