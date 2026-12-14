/**
 * 1Password .1pux (1Password Unencrypted Export), following 1Password's public format documentation
 * (support.1password.com/1pux-format): a ZIP with `export.attributes`, `export.data` and `files/`.
 *
 *   export.data = { accounts: [{ attrs, vaults: [{ attrs, items: [...] }] }] }
 *   item        = { uuid, favIndex, createdAt, updatedAt, state, categoryUuid, details, overview }
 *   details     = { loginFields[], notesPlain, sections[{ title, name, fields[{ title, id, value: {kind: …} }] }],
 *                   passwordHistory[{ value, time }], documentAttributes?, password?, passkey? }
 *   overview    = { title, subtitle, url, urls[{ label, url }], tags[] }
 *
 * Attachments and documents are in `files/<documentId>__<fileName>`.
 */
import { newId } from "../crypto.ts";
import type { CategoryId, Field, Item, ItemVersion } from "../types.ts";
import { ResultBuilder, addField, addOtp, addUrls, cardTypeName, ensureSection, fieldByPurpose, mimeOf, setTags, setTimes, templateField, toDate, toMillis, toMonthYear } from "./build.ts";
import { ImportError, type ImportFile, type ImportOptions, type ImportResult } from "./types.ts";
import { readZip, zipEntry, type ZipEntry } from "./zip.ts";
import { t } from "../i18n/index.ts";

/** 1Password category UUIDs (as documented for .1pux and the 1Password CLI). */
export const ONEPASSWORD_CATEGORIES: Record<string, CategoryId> = {
  "001": "LOGIN",
  "002": "CREDIT_CARD",
  "003": "SECURE_NOTE",
  "004": "IDENTITY",
  "005": "PASSWORD",
  "006": "DOCUMENT",
  "100": "SOFTWARE_LICENSE",
  "101": "BANK_ACCOUNT",
  "102": "DATABASE",
  "103": "DRIVER_LICENSE",
  "104": "OUTDOOR_LICENSE",
  "105": "MEMBERSHIP",
  "106": "PASSPORT",
  "107": "REWARD_PROGRAM",
  "108": "SOCIAL_SECURITY_NUMBER",
  "109": "WIRELESS_ROUTER",
  "110": "SERVER",
  "111": "EMAIL_ACCOUNT",
  "112": "API_CREDENTIAL",
  "113": "MEDICAL_RECORD",
  "114": "SSH_KEY",
  "115": "CRYPTO_WALLET",
};

/**
 * Field ids used by 1Password's built-in templates whose titles differ from OpenPassword's labels. Fields are
 * matched by title first (the templates share labels), then by these ids.
 */
const FIELD_IDS: Partial<Record<CategoryId, Record<string, string>>> = {
  CREDIT_CARD: { cardholder: "cardholder name", ccnum: "number", cvv: "verification number", expiry: "expiry date", validFrom: "valid from", bank: "issuing bank", phoneLocal: "phone (local)", phoneTollFree: "phone (toll free)", phoneIntl: "phone (intl)", pin: "PIN", creditLimit: "credit limit", cashLimit: "cash withdrawal limit", interest: "interest rate", issuenumber: "issue number" },
  IDENTITY: { firstname: "first name", lastname: "last name", birthdate: "birth date", jobtitle: "job title", defphone: "default phone", homephone: "home", cellphone: "cell", busphone: "business", reminderq: "reminder question", remindera: "reminder answer" },
  BANK_ACCOUNT: { bankName: "bank name", owner: "name on account", accountType: "type", routingNo: "routing number", accountNo: "account number", swift: "SWIFT", iban: "IBAN", telephonePin: "PIN", branchPhone: "phone", branchAddress: "address" },
  DATABASE: { database_type: "type", hostname: "server", sid: "SID", options: "connection options" },
  DRIVER_LICENSE: { fullname: "full name", birthdate: "date of birth", class: "license class", conditions: "conditions / restrictions", expiry_date: "expiry date" },
  EMAIL_ACCOUNT: { pop_type: "type", pop_username: "username", pop_server: "server", pop_port: "port number", pop_password: "password", pop_security: "security", pop_authentication: "auth method", smtp_server: "SMTP server", provider_website: "provider's website", phone_local: "phone (local)", phone_tollfree: "phone (toll free)" },
  MEMBERSHIP: { org_name: "group", member_name: "member name", member_since: "member since", expiry_date: "expiry date", membership_no: "member ID", phone: "telephone" },
  OUTDOOR_LICENSE: { name: "full name", valid_from: "valid from", game: "approved wildlife", quota: "maximum quota" },
  PASSPORT: { issuing_country: "issuing country", fullname: "full name", issuing_authority: "issuing authority", birthdate: "date of birth", birthplace: "place of birth", issue_date: "issued on", expiry_date: "expiry date" },
  REWARD_PROGRAM: { company_name: "company name", member_name: "member name", membership_no: "member ID", member_since: "member since", customer_service_phone: "customer service phone", reservations_phone: "phone for reservations" },
  SOFTWARE_LICENSE: { product_version: "version", reg_code: "license key", reg_name: "licensed to", reg_email: "registered email", download_link: "download page", publisher_name: "publisher", publisher_website: "website", retail_price: "retail price", support_email: "support email", order_date: "purchase date", order_number: "order number", order_total: "order total" },
  WIRELESS_ROUTER: { name: "base station name", password: "base station password", server: "server / IP address", airport_id: "AirPort ID", network_name: "network name", wireless_security: "wireless security", wireless_password: "wireless network password", disk_password: "attached storage password" },
  SERVER: { admin_console_url: "admin console URL", admin_console_username: "admin console username", admin_console_password: "console password", support_contact_url: "support URL", support_contact_phone: "support phone" },
  MEDICAL_RECORD: { healthcareprofessional: "healthcare professional", reason: "reason for visit" },
  CRYPTO_WALLET: { recoveryPhrase: "recovery phrase", walletAddress: "wallet address" },
  API_CREDENTIAL: { validFrom: "valid from" },
  SSH_KEY: { private_key: "private key" },
};

/** 1Password's built-in section names → OpenPassword section titles (for unmatched fields of those sections). */
const SECTION_TITLES: Record<string, string> = {
  contactInfo: "Contact Information",
  details: "Additional Details",
  name: "Identification",
  address: "Address",
  internet: "Internet Details",
  branchInfo: "Branch Information",
  SMTP: "SMTP",
  Contact: "Contact Information",
  admin_console: "Admin Console",
  hosting_provider_details: "Hosting Provider",
  customer: "Customer",
  publisher: "Publisher",
  order: "Order",
  extra: "More Information",
  medication: "Medication",
};

interface PuxValue {
  [kind: string]: unknown;
}
interface PuxField {
  title?: string;
  id?: string;
  value?: PuxValue;
  multiline?: boolean;
}
interface PuxSection {
  title?: string;
  name?: string;
  fields?: PuxField[];
}
interface PuxLoginField {
  value?: string;
  id?: string;
  name?: string;
  fieldType?: string;
  designation?: string;
}
interface PuxFileAttrs {
  fileName?: string;
  documentId?: string;
  decryptedSize?: number;
}
interface PuxItem {
  uuid?: string;
  favIndex?: number;
  createdAt?: number;
  updatedAt?: number;
  state?: string;
  categoryUuid?: string;
  details?: {
    loginFields?: PuxLoginField[];
    notesPlain?: string;
    sections?: PuxSection[];
    passwordHistory?: { value?: string; time?: number }[];
    documentAttributes?: PuxFileAttrs;
    password?: string;
    passkey?: { credentialId?: string; rpId?: string; userHandle?: string };
  };
  overview?: {
    title?: string;
    subtitle?: string;
    url?: string;
    urls?: { label?: string; url?: string }[];
    tags?: string[];
  };
}
interface PuxVault {
  attrs?: { uuid?: string; name?: string; desc?: string; type?: string };
  items?: PuxItem[];
}
interface PuxData {
  accounts?: { attrs?: { uuid?: string; accountName?: string; name?: string; email?: string }; vaults?: PuxVault[] }[];
}

export async function import1pux(file: ImportFile, opts: ImportOptions = {}): Promise<ImportResult> {
  let entries: ZipEntry[];
  try {
    entries = readZip(file.bytes);
  } catch {
    throw new ImportError(t("This isn't a {app} .1pux file (it isn't a ZIP archive).", { app: "1Password" }));
  }
  const dataEntry = zipEntry(entries, "export.data", true);
  if (!dataEntry) throw new ImportError(t("This ZIP file has no export.data, so it isn't a {app} .1pux export.", { app: "1Password" }));
  let data: PuxData;
  try {
    data = JSON.parse(await dataEntry.text()) as PuxData;
  } catch {
    throw new ImportError("export.data in this .1pux file isn't valid JSON.");
  }
  const b = new ResultBuilder("1pux", "1Password (.1pux)", opts);
  const fileEntries = new Map<string, ZipEntry>();
  for (const e of entries) {
    const m = /(?:^|\/)files\/([^/]+?)__(.+)$/.exec(e.name);
    if (m && !e.dir) fileEntries.set(m[1], e);
  }
  const multiAccount = (data.accounts?.length ?? 0) > 1;
  for (const acct of data.accounts ?? []) {
    const acctName = acct.attrs?.accountName || acct.attrs?.name || acct.attrs?.email || "1Password";
    for (const v of acct.vaults ?? []) {
      const vuuid = v.attrs?.uuid || newId();
      const key = `${acct.attrs?.uuid ?? "account"}/${vuuid}`;
      const vname = v.attrs?.name || (v.attrs?.type === "P" ? "Personal" : "Vault");
      b.vault(key, multiAccount ? `${vname} (${acctName})` : vname, { description: v.attrs?.desc ?? "", personal: v.attrs?.type === "P" });
      for (const pi of v.items ?? []) {
        try {
          const item = convertItem(b, pi, fileEntries);
          if (item) b.add(item, key);
        } catch (e) {
          b.skip(pi.overview?.title ?? "Untitled", t("Couldn't be read: {message}", { message: (e as Error).message }));
        }
      }
    }
  }
  return b.result();
}

function fileRef(b: ResultBuilder, attrs: PuxFileAttrs, files: Map<string, ZipEntry>, title: string): Field["file"] | null {
  const entry = attrs.documentId ? files.get(attrs.documentId) : undefined;
  const name = attrs.fileName || "file";
  if (!entry) {
    b.warn(title, t("The file \"{name}\" isn't in the export, so it wasn't imported.", { name }));
    return null;
  }
  return b.file(name, attrs.decryptedSize ?? entry.size, () => entry.read(), mimeOf(name));
}

/** A 1Password field value → OpenPassword field (type, value and extras). */
function convertValue(b: ResultBuilder, v: PuxValue, files: Map<string, ZipEntry>, title: string): Partial<Field> | null {
  const kind = Object.keys(v)[0];
  const raw = v[kind];
  const str = (x: unknown) => (x === null || x === undefined ? "" : String(x));
  switch (kind) {
    case "concealed":
      return { type: "concealed", value: str(raw) };
    case "string":
      return { type: str(raw).includes("\n") ? "multiline" : "text", value: str(raw) };
    case "totp":
      return { type: "otp", value: str(raw) };
    case "url":
      return { type: "url", value: str(raw) };
    case "phone":
      return { type: "phone", value: str(raw) };
    case "email": {
      const e = raw as { email_address?: string } | string | null;
      return { type: "email", value: typeof e === "string" ? e : str(e?.email_address) };
    }
    case "date":
      return { type: "date", value: raw ? toDate(raw) : "" };
    case "monthYear":
      return { type: "monthYear", value: raw ? toMonthYear(String(raw)) : "" };
    case "menu":
      return { type: "menu", value: str(raw) };
    case "gender":
      return { type: "menu", value: str(raw) ? str(raw)[0].toUpperCase() + str(raw).slice(1) : "" };
    case "creditCardNumber":
      return { type: "creditCardNumber", value: str(raw) };
    case "creditCardType":
      return { type: "creditCardType", value: cardTypeName(str(raw)) };
    case "address": {
      const a = (raw ?? {}) as Record<string, string>;
      return { type: "address", value: "", address: { street: a.street ?? "", city: a.city ?? "", state: a.state ?? "", zip: a.zip ?? "", country: (a.country ?? "").toUpperCase() } };
    }
    case "sshKey": {
      const k = raw as { privateKey?: string } | string | null;
      return { type: "sshKey", value: typeof k === "string" ? k : str(k?.privateKey) };
    }
    case "file": {
      const ref = fileRef(b, (raw ?? {}) as PuxFileAttrs, files, title);
      return ref ? { type: "file", value: ref.name, file: ref } : null;
    }
    case "reference":
      // a link to another item: the target gets a new id here, so keep the reference as text
      return { type: "text", value: str(raw) ? `1Password item ${str(raw)}` : "" };
    default:
      return raw === null || raw === undefined || typeof raw === "object" ? null : { type: "text", value: str(raw) };
  }
}

const LOGIN_FIELD_TYPES: Record<string, Field["type"]> = { P: "concealed", E: "email", U: "url", TEL: "phone", A: "multiline" };

function convertItem(b: ResultBuilder, pi: PuxItem, files: Map<string, ZipEntry>): Item | null {
  const title = pi.overview?.title?.trim() || "Untitled";
  const known = ONEPASSWORD_CATEGORIES[pi.categoryUuid ?? ""];
  const category: CategoryId = known ?? "SECURE_NOTE";
  if (!known) b.warn(title, t("Unknown {app} category {value}: imported as a Secure Note with all its fields.", { app: "1Password", value: pi.categoryUuid ?? "?" }));
  const item = b.item(category, title);
  const d = pi.details ?? {};
  item.favorite = (pi.favIndex ?? 0) > 0;
  setTimes(item, toMillis(pi.createdAt), toMillis(pi.updatedAt));
  if (pi.state === "archived") item.archivedAt = item.updatedAt;
  setTags(item, pi.overview?.tags ?? []);
  item.notes = d.notesPlain ?? "";

  // websites
  const urls = pi.overview?.urls?.length ? pi.overview.urls.map((u) => ({ url: u.url ?? "", label: u.label || undefined })) : [];
  if (pi.overview?.url && !urls.some((u) => u.url === pi.overview!.url)) urls.unshift({ url: pi.overview.url, label: undefined });
  if (urls.length) {
    // categories without a website row still keep their URLs
    addUrls(item, urls);
  }

  // login fields
  for (const lf of d.loginFields ?? []) {
    const value = lf.value ?? "";
    if (!value) continue;
    if (lf.designation === "username" || lf.designation === "password") {
      const purpose = lf.designation === "username" ? "USERNAME" : "PASSWORD";
      const f = fieldByPurpose(item, purpose);
      if (f && !f.value) f.value = value;
      else addField(item, { label: lf.designation, value, type: purpose === "PASSWORD" ? "concealed" : "text" });
      continue;
    }
    if (lf.fieldType === "C" || lf.fieldType === "R" || lf.fieldType === "B" || lf.fieldType === "I") continue; // checkboxes, radios, buttons
    addField(item, { label: lf.name || lf.designation || "field", value, type: LOGIN_FIELD_TYPES[lf.fieldType ?? ""] ?? "text", section: "Login fields" });
  }
  if (d.password && category === "PASSWORD") {
    const f = fieldByPurpose(item, "PASSWORD");
    if (f) f.value = d.password;
  }

  // documents
  if (d.documentAttributes && category === "DOCUMENT") {
    const ref = fileRef(b, d.documentAttributes, files, title);
    const f = item.sections[0].fields.find((x) => x.type === "file");
    if (ref && f) {
      f.file = ref;
      f.value = ref.name;
    }
  }

  // sections
  const ids = FIELD_IDS[category] ?? {};
  for (const s of d.sections ?? []) {
    const secTitle = s.title?.trim() || (s.name ? (SECTION_TITLES[s.name] ?? "") : "");
    for (const pf of s.fields ?? []) {
      if (!pf.value) continue;
      const conv = convertValue(b, pf.value, files, title);
      if (!conv) continue;
      const empty = conv.type === "address" ? Object.values(conv.address ?? {}).every((x) => !x) : conv.type === "file" ? !conv.file : !conv.value;
      if (empty) continue;
      const label = pf.title?.trim() || (pf.id ? (ids[pf.id] ?? pf.id) : "") || "field";
      if (conv.type === "otp") {
        addOtp(item, conv.value, label === "one-time password" || /^(totp|otp)/i.test(label) ? "one-time password" : label, secTitle || undefined);
        continue;
      }
      // a template field with the same label (or a known id), in this section or the main one
      const byId = pf.id ? ids[pf.id] : undefined;
      let target = templateField(item, label, secTitle) ?? (byId ? templateField(item, byId, secTitle) : undefined);
      if (!target && !s.title) target = templateField(item, label) ?? (byId ? templateField(item, byId) : undefined);
      if (target && (target.type === conv.type || compatible(target.type, conv.type ?? "text"))) {
        if (target.value || target.file || (target.address && Object.values(target.address).some(Boolean))) target = undefined;
      } else target = undefined;
      if (target) {
        if (conv.type === "address") target.address = conv.address;
        else if (conv.type === "file") {
          target.file = conv.file;
          target.value = conv.value ?? "";
        } else {
          const v = conv.value ?? "";
          target.value = target.type === "monthYear" ? toMonthYear(v) || v : target.type === "date" ? toDate(v.length === 7 ? `${v}-01` : v) || v : v;
          if (target.type === "menu" && target.options && target.value && !target.options.includes(target.value)) {
            const match = target.options.find((o) => o.toLowerCase() === target!.value.toLowerCase());
            if (match) target.value = match;
            else target.options = [...target.options, target.value];
          }
        }
        continue;
      }
      const sec = ensureSection(item, secTitle);
      const f: Field = { id: newId(), type: conv.type ?? "text", label, value: conv.value ?? "" };
      if (conv.address) f.address = conv.address;
      if (conv.file) f.file = conv.file;
      if (f.type === "menu") f.options = ["", f.value];
      if (pf.multiline && f.type === "text") f.type = "multiline";
      sec.fields.push(f);
    }
  }
  if (d.passkey?.credentialId) {
    b.warn(title, t("Has a passkey for {value}: {app} doesn't export passkeys' private keys, so it wasn't imported. Create a new passkey on the website after importing.", { app: "1Password", value: d.passkey.rpId ?? t("a website") }));
  }

  // password history → item history (newest first), so OpenPassword shows it as the password's history
  const hist = (d.passwordHistory ?? []).filter((h) => h.value).sort((a, c) => (c.time ?? 0) - (a.time ?? 0));
  if (hist.length && fieldByPurpose(item, "PASSWORD")) {
    const history: ItemVersion[] = [];
    for (const h of hist) {
      const { history: _h, shares: _s, id: _i, vaultId: _v, version: _ver, ...snap } = structuredClone(item);
      void _h;
      void _s;
      void _i;
      void _v;
      void _ver;
      const pw = fieldByPurpose(snap, "PASSWORD");
      if (pw) pw.value = h.value!;
      else continue;
      history.push({ savedAt: toMillis(h.time) ?? item.updatedAt, snapshot: snap });
    }
    item.history = history;
  }
  return item;
}

function compatible(a: Field["type"], b: Field["type"]): boolean {
  const text = new Set(["text", "multiline", "menu", "email", "url", "phone", "creditCardType"]);
  if (text.has(a) && text.has(b)) return true;
  if (a === "concealed" && (b === "text" || b === "concealed")) return true;
  if (a === "creditCardNumber" && (b === "text" || b === "concealed")) return true;
  if ((a === "date" || a === "monthYear") && (b === "date" || b === "monthYear")) return true;
  if (a === "sshKey" && (b === "concealed" || b === "text" || b === "multiline")) return true;
  if (a === "multiline" && b === "concealed") return true;
  return false;
}
