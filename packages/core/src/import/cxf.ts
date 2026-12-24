/**
 * FIDO Alliance Credential Exchange Format (CXF) v1.0 — import, and the shared JSON types.
 * (fidoalliance.org/specs/cx/cxf-v1.0-ps-20250814.html)
 *
 *   Header     { version: { major: 1, minor: 0 }, exporterRpId, exporterDisplayName, timestamp, accounts: Account[] }
 *   Account    { id, username, email, fullName?, collections: Collection[], items: Item[], extensions? }
 *   Item       { id, creationAt?, modifiedAt?, title, subtitle?, favorite?, scope?: { urls, androidApps },
 *                credentials: Credential[], tags?, extensions? }
 *   Collection { id, creationAt?, modifiedAt?, title, subtitle?, items: LinkedItem[], subCollections?, extensions? }
 *   EditableField { id?, fieldType, value, label?, extensions? }
 *
 * Credential types handled: basic-auth, passkey, totp, note, credit-card, address, person-name, api-key,
 * ssh-key, wifi, social-security-number, drivers-license, passport, identity-document, custom-fields,
 * generated-password, file (metadata only), item-reference (as text).
 */
import { CATEGORY_MAP } from "../categories.ts";
import { fromB64, toB64Url } from "../encoding.ts";
import type { CategoryId, FieldType, Item } from "../types.ts";
import { ResultBuilder, addField, addOtp, addUrls, cardTypeName, parseJson, put, setAddress, setPassword, setTags, setTimes, setUsername, textOf, toMillis } from "./build.ts";
import { passkeyField, passkeyFromPkcs8 } from "./passkeys.ts";
import { ed25519Pkcs8ToOpenSsh, pemOf } from "./sshkeys.ts";
import { ImportError, type ImportFile, type ImportOptions, type ImportResult } from "./types.ts";
import { isZip, readZip } from "./zip.ts";
import { t } from "../i18n/index.ts";

export type CxfFieldType = "string" | "concealed-string" | "email" | "number" | "boolean" | "date" | "year-month" | "wifi-network-security-type" | "country-code" | "subdivision-code";

export interface CxfEditableField {
  id?: string;
  fieldType: CxfFieldType | string;
  value: string;
  label?: string;
  extensions?: CxfExtension[];
}

export interface CxfExtension {
  name: string;
  [k: string]: unknown;
}

export interface CxfCredential {
  type: string;
  [k: string]: unknown;
}

export interface CxfItem {
  id: string;
  creationAt?: number;
  modifiedAt?: number;
  title: string;
  subtitle?: string;
  favorite?: boolean;
  scope?: { urls: string[]; androidApps: { bundleId: string; certificate?: unknown; name?: string }[] };
  credentials: CxfCredential[];
  tags?: string[];
  extensions?: CxfExtension[];
}

export interface CxfLinkedItem {
  item: string;
  account?: string;
}

export interface CxfCollection {
  id: string;
  creationAt?: number;
  modifiedAt?: number;
  title: string;
  subtitle?: string;
  items: CxfLinkedItem[];
  subCollections?: CxfCollection[];
  extensions?: CxfExtension[];
}

export interface CxfAccount {
  id: string;
  username: string;
  email: string;
  fullName?: string;
  collections: CxfCollection[];
  items: CxfItem[];
  extensions?: CxfExtension[];
}

export interface CxfHeader {
  version: { major: number; minor: number };
  exporterRpId: string;
  exporterDisplayName: string;
  timestamp: number;
  accounts: CxfAccount[];
}

/** OpenPassword's own extension on items, so an OpenPassword → OpenPassword round trip keeps the category. */
export const CXF_OPW_EXTENSION = "openpassword.app/item";

export function isCxf(v: unknown): v is CxfHeader {
  if (!v || typeof v !== "object") return false;
  const o = v as Record<string, unknown>;
  return !!o.version && typeof o.version === "object" && Array.isArray(o.accounts) && ("exporterRpId" in o || "exporterDisplayName" in o);
}

const ef = (v: unknown): CxfEditableField | null => {
  if (v === null || v === undefined) return null;
  if (typeof v === "string") return { fieldType: "string", value: v };
  if (typeof v === "object" && "value" in (v as object)) {
    const o = v as CxfEditableField & { type?: string };
    return { ...o, fieldType: o.fieldType ?? o.type ?? "string", value: o.value === null || o.value === undefined ? "" : String(o.value) };
  }
  return null;
};
const val = (v: unknown) => ef(v)?.value ?? "";

const FIELD_TYPES: Record<string, FieldType> = {
  string: "text",
  "concealed-string": "concealed",
  email: "email",
  number: "text",
  boolean: "text",
  date: "date",
  "year-month": "monthYear",
  "wifi-network-security-type": "menu",
  "country-code": "text",
  "subdivision-code": "text",
};

const WIFI: Record<string, string> = {
  unsecured: "None",
  "wpa-personal": "WPA",
  "wpa2-personal": "WPA2 Personal",
  "wpa3-personal": "WPA3 Personal",
  wep: "WEP",
};

const credentialCategory: Record<string, CategoryId> = {
  "credit-card": "CREDIT_CARD",
  "ssh-key": "SSH_KEY",
  wifi: "WIRELESS_ROUTER",
  "api-key": "API_CREDENTIAL",
  "drivers-license": "DRIVER_LICENSE",
  passport: "PASSPORT",
  "social-security-number": "SOCIAL_SECURITY_NUMBER",
  "person-name": "IDENTITY",
  address: "IDENTITY",
  "identity-document": "IDENTITY",
  file: "DOCUMENT",
  "basic-auth": "LOGIN",
  passkey: "LOGIN",
};

/**
 * A passkey's `fido2Extensions`: the PRF secrets (`hmacCredentials`: used as they are, both 32 bytes, else ignored),
 * and whether there is anything OpenPassword leaves out.
 */
function fido2Extensions(v: unknown): { hmac?: { uv: string; noUv: string }; unsupported: boolean } {
  if (!v || typeof v !== "object") return { unsupported: false };
  const { hmacCredentials, ...others } = v as Record<string, unknown>;
  const unsupported = Object.values(others).some((x) => x !== null && x !== undefined);
  if (!hmacCredentials || typeof hmacCredentials !== "object") return { unsupported };
  const h = hmacCredentials as { algorithm?: unknown; credWithUV?: unknown; credWithoutUV?: unknown };
  const secret = (x: unknown) => {
    try {
      const b = typeof x === "string" ? fromB64(x) : null;
      return b?.length === 32 ? toB64Url(b) : null;
    } catch {
      return null;
    }
  };
  const uv = secret(h.credWithUV);
  const noUv = secret(h.credWithoutUV);
  if (h.algorithm === "hmac-sha256" && uv && noUv) return { hmac: { uv, noUv }, unsupported };
  return { unsupported: true };
}

function pickCategory(ci: CxfItem): CategoryId {
  const ext = ci.extensions?.find((e) => e.name === CXF_OPW_EXTENSION);
  const declared = ext?.category as CategoryId | undefined;
  if (declared && CATEGORY_MAP[declared]) return declared;
  const types = ci.credentials.map((c) => c.type);
  for (const kind of ["credit-card", "ssh-key", "wifi", "api-key", "drivers-license", "passport", "social-security-number", "identity-document", "person-name", "address"]) if (types.includes(kind)) return credentialCategory[kind];
  if (types.includes("basic-auth") || types.includes("passkey") || types.includes("totp") || types.includes("generated-password")) {
    const ba = ci.credentials.find((c) => c.type === "basic-auth");
    if (ba && !val(ba.username) && !ci.scope?.urls?.length && !types.includes("passkey") && !types.includes("totp")) return "PASSWORD";
    return "LOGIN";
  }
  if (types.includes("file") && types.every((kind) => kind === "file" || kind === "note")) return "DOCUMENT";
  return "SECURE_NOTE";
}

export async function importCxf(file: ImportFile, opts: ImportOptions = {}): Promise<ImportResult> {
  let text: string;
  if (isZip(file.bytes)) {
    const entries = readZip(file.bytes);
    const idx = entries.find((e) => /(^|\/)index\.jcf$/i.test(e.name)) ?? entries.find((e) => /\.(json|jcf)$/i.test(e.name));
    if (!idx) throw new ImportError(t("This ZIP file has no CXF index.jcf."));
    text = await idx.text();
  } else text = textOf(file.bytes);
  const data = parseJson(text);
  if (!isCxf(data)) throw new ImportError(t("This doesn't look like a Credential Exchange (CXF) file."));
  if (data.version.major !== 1) throw new ImportError(t("This CXF file is version {major}.{minor}; OpenPassword reads version 1.", { major: data.version.major, minor: data.version.minor }), "unsupported");
  const b = new ResultBuilder("cxf", `Credential Exchange (CXF) from ${data.exporterDisplayName || data.exporterRpId || "another app"}`, opts);
  const multi = data.accounts.length > 1;
  for (const acct of data.accounts) {
    // top-level collections become vaults; nested ones become tags
    const where = new Map<string, { vault: string; tags: string[] }>();
    const walk = (c: CxfCollection, vault: string, path: string[]) => {
      for (const li of c.items ?? []) {
        if (li.account && li.account !== acct.id) continue;
        if (!where.has(li.item)) where.set(li.item, { vault, tags: path.length ? [path.join("/")] : [] });
      }
      for (const s of c.subCollections ?? []) walk(s, vault, [...path, s.title]);
    };
    for (const c of acct.collections ?? []) {
      const key = `${acct.id}/${c.id}`;
      b.vault(key, multi ? `${c.title} (${acct.email || acct.username})` : c.title, { description: c.subtitle ?? "" });
      walk(c, key, []);
    }
    for (const ci of acct.items ?? []) {
      try {
        const item = await convertItem(b, ci);
        const w = where.get(ci.id);
        if (w) setTags(item, w.tags);
        b.add(item, w?.vault);
      } catch (e) {
        b.skip(ci.title || "Untitled", t("Couldn't be read: {message}", { message: (e as Error).message }));
      }
    }
  }
  return b.result();
}

async function convertItem(b: ResultBuilder, ci: CxfItem): Promise<Item> {
  const category = pickCategory(ci);
  const item = b.item(category, ci.title || "Untitled");
  const title = item.title;
  if (category === "LOGIN" || category === "PASSWORD") item.websites = item.websites.filter((w) => w.url);
  addUrls(item, ci.scope?.urls ?? []);
  for (const app of ci.scope?.androidApps ?? []) if (app.bundleId) addField(item, { label: "Android app", value: app.bundleId, section: "Apps" });
  item.favorite = !!ci.favorite;
  setTimes(item, toMillis(ci.creationAt), toMillis(ci.modifiedAt));
  setTags(item, ci.tags ?? []);
  const ext = ci.extensions?.find((e) => e.name === CXF_OPW_EXTENSION);
  if (ext && typeof ext.archived === "boolean" && ext.archived) item.archivedAt = item.updatedAt;
  for (const c of ci.credentials ?? []) {
    switch (c.type) {
      case "basic-auth":
        setUsername(item, val(c.username));
        setPassword(item, val(c.password));
        break;
      case "generated-password":
        setPassword(item, typeof c.password === "string" ? c.password : val(c.password));
        break;
      case "passkey": {
        const key = typeof c.key === "string" ? fromB64(c.key) : null;
        if (!key || typeof c.credentialId !== "string" || typeof c.rpId !== "string") {
          b.warn(title, t("A passkey without its key couldn't be imported."));
          break;
        }
        const { hmac, unsupported } = fido2Extensions(c.fido2Extensions);
        try {
          const pk = await passkeyFromPkcs8({
            credentialId: toB64Url(fromB64(c.credentialId)),
            rpId: c.rpId,
            userHandle: typeof c.userHandle === "string" ? toB64Url(fromB64(c.userHandle)) : "",
            userName: String(c.username ?? ""),
            userDisplayName: String(c.userDisplayName ?? ""),
            pkcs8: key,
            createdAt: toMillis(ci.creationAt) ?? undefined,
            hmac,
          });
          item.sections[0].fields.push(passkeyField(pk));
          if (unsupported) b.warn(title, t("The passkey for {rpId} has WebAuthn extension data (large blob, payments…) that OpenPassword doesn't support; it was left out.", { rpId: c.rpId }));
        } catch {
          b.warn(title, t("The passkey for {rpId} uses a key type OpenPassword doesn't support (only ES256 and ML-DSA).", { rpId: c.rpId }));
        }
        break;
      }
      case "totp": {
        const secret = String(c.secret ?? "").replace(/\s/g, "");
        if (!secret) break;
        const alg = String(c.algorithm ?? "sha1").toLowerCase();
        if (alg === "steam") {
          addOtp(item, `steam://${secret}`);
          break;
        }
        const period = Number(c.period) || 30;
        const digits = Number(c.digits) || 6;
        const issuer = c.issuer ? String(c.issuer) : "";
        const account = c.username ? String(c.username) : "";
        const params = new URLSearchParams({ secret });
        if (issuer) params.set("issuer", issuer);
        if (alg !== "sha1") params.set("algorithm", alg.toUpperCase());
        if (digits !== 6) params.set("digits", String(digits));
        if (period !== 30) params.set("period", String(period));
        const label = encodeURIComponent(issuer ? `${issuer}:${account}` : account);
        addOtp(item, `otpauth://totp/${label}?${params.toString()}`);
        break;
      }
      case "note": {
        const text = val(c.content);
        if (text) item.notes = item.notes ? `${item.notes}\n\n${text}` : text;
        break;
      }
      case "credit-card":
        put(item, "number", val(c.number));
        put(item, "cardholder name", val(c.fullName));
        put(item, "type", cardTypeName(val(c.cardType), val(c.number)));
        put(item, "verification number", val(c.verificationNumber));
        put(item, "PIN", val(c.pin));
        put(item, "expiry date", val(c.expiryDate));
        put(item, "valid from", val(c.validFrom));
        break;
      case "address":
        setAddress(item, "address", { street: val(c.streetAddress), city: val(c.city), state: val(c.territory), zip: val(c.postalCode), country: val(c.country) });
        if (val(c.tel)) put(item, category === "IDENTITY" ? "default phone" : "phone", val(c.tel), { type: "phone" });
        break;
      case "person-name":
        put(item, "first name", val(c.given));
        put(item, "initial", val(c.given2));
        put(item, "last name", [val(c.surnamePrefix), val(c.surname), val(c.surname2)].filter(Boolean).join(" "));
        for (const k of ["title", "givenInformal", "credentials", "generation"]) if (val(c[k])) addField(item, { label: k === "givenInformal" ? "nickname" : k, value: val(c[k]), section: "Identification" });
        break;
      case "api-key":
        put(item, "credential", val(c.key), { type: "concealed" });
        put(item, "username", val(c.username));
        put(item, "type", val(c.keyType));
        put(item, "hostname", val(c.url));
        put(item, "valid from", val(c.validFrom));
        put(item, "expires", val(c.expiryDate));
        break;
      case "ssh-key": {
        const der = typeof c.privateKey === "string" ? fromB64(c.privateKey) : null;
        const comment = typeof c.keyComment === "string" ? c.keyComment : "";
        const ossh = der ? await ed25519Pkcs8ToOpenSsh(der, comment) : null;
        put(item, "private key", ossh ?? (der ? pemOf(der) : ""));
        if (comment && !ossh) addField(item, { label: "comment", value: comment }); // OpenSSH keys carry their comment
        if (val(c.creationDate)) addField(item, { label: "created", value: val(c.creationDate), type: "date" });
        if (val(c.expiryDate)) addField(item, { label: "expires", value: val(c.expiryDate), type: "date" });
        break;
      }
      case "wifi": {
        put(item, "network name", val(c.ssid));
        put(item, "wireless network password", val(c.passphrase));
        const sec = val(c.networkSecurityType);
        if (sec) put(item, "wireless security", WIFI[sec] ?? sec);
        if (val(c.hidden) === "true") addField(item, { label: "hidden network", value: "yes" });
        break;
      }
      case "social-security-number":
        put(item, "name", val(c.name));
        put(item, "number", val(c.number));
        break;
      case "drivers-license":
        put(item, "full name", val(c.fullName));
        put(item, "date of birth", val(c.birthDate));
        put(item, "number", val(c.licenseNumber));
        put(item, "license class", val(c.licenseClass));
        put(item, "state", val(c.territory));
        put(item, "country", val(c.country));
        put(item, "expiry date", val(c.expiryDate).slice(0, 7));
        if (val(c.issueDate)) addField(item, { label: "issued on", value: val(c.issueDate), type: "date" });
        if (val(c.issuingAuthority)) addField(item, { label: "issuing authority", value: val(c.issuingAuthority) });
        break;
      case "passport":
        put(item, "issuing country", val(c.issuingCountry));
        put(item, "type", val(c.passportType));
        put(item, "number", val(c.passportNumber));
        put(item, "full name", val(c.fullName));
        put(item, "nationality", val(c.nationality));
        put(item, "date of birth", val(c.birthDate));
        put(item, "place of birth", val(c.birthPlace));
        put(item, "sex", val(c.sex));
        put(item, "issued on", val(c.issueDate));
        put(item, "expiry date", val(c.expiryDate));
        put(item, "issuing authority", val(c.issuingAuthority));
        if (val(c.nationalIdentificationNumber)) addField(item, { label: "national ID number", value: val(c.nationalIdentificationNumber) });
        break;
      case "identity-document": {
        const sec = "Identity document";
        const pairs: [string, string, FieldType?][] = [
          ["document number", val(c.documentNumber)],
          ["identification number", val(c.identificationNumber)],
          ["issuing country", val(c.issuingCountry)],
          ["nationality", val(c.nationality)],
          ["full name", val(c.fullName)],
          ["birth date", val(c.birthDate), "date"],
          ["place of birth", val(c.birthPlace)],
          ["sex", val(c.sex)],
          ["issued on", val(c.issueDate), "date"],
          ["expires", val(c.expiryDate), "date"],
          ["issuing authority", val(c.issuingAuthority)],
        ];
        for (const [label, value, type] of pairs) if (value) addField(item, { label, value, type, section: sec });
        break;
      }
      case "custom-fields": {
        const section = typeof c.label === "string" ? c.label : "";
        for (const raw of (c.fields as unknown[]) ?? []) {
          const f = ef(raw);
          if (!f || !f.value) continue;
          const label = f.label || "field";
          // OpenPassword exports put template fields here; put them back where they were
          if (category !== "SECURE_NOTE" && trySetTemplate(item, label, f.value, section)) continue;
          addField(item, { label, value: f.value, type: FIELD_TYPES[f.fieldType] ?? "text", section: section || "Custom fields" });
        }
        break;
      }
      case "file": {
        const name = String(c.name ?? "file");
        b.warn(title, t("The file \"{name}\" isn't included in this CXF file, so it wasn't imported.", { name }));
        break;
      }
      case "item-reference": {
        const ref = (c.reference ?? {}) as { item?: string };
        if (ref.item) addField(item, { label: "linked item", value: `CXF item ${ref.item}` });
        break;
      }
      default:
        b.warn(title, t("Has a \"{type}\" credential that OpenPassword doesn't support; it was left out.", { type: c.type }));
    }
  }
  return item;
}

function trySetTemplate(item: Item, label: string, value: string, section: string): boolean {
  const l = label.toLowerCase();
  const secs = section ? item.sections.filter((s) => s.title.toLowerCase() === section.toLowerCase()) : item.sections.slice(0, 1);
  for (const s of secs) {
    const f = s.fields.find((x) => x.label.toLowerCase() === l && !x.value && x.type !== "address" && x.type !== "file");
    if (f) {
      f.value = value;
      return true;
    }
  }
  return false;
}
