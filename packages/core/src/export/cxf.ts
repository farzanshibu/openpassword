/**
 * Export to the FIDO Alliance Credential Exchange Format (CXF) v1.0 — the JSON a CXF importer reads. One CXF
 * account holds every item; each OpenPassword vault is a collection. See import/cxf.ts for the types.
 *
 * Not carried: file attachments and Document files (CXF keeps file contents outside the JSON), item history,
 * share links, sign-in-with references to other items (kept as text), Watchtower settings.
 */
import { fromB64, toB64Url, utf8 } from "../encoding.ts";
import { parseOtp } from "../totp.ts";
import type { Field, FieldType, Item } from "../types.ts";
import { CXF_OPW_EXTENSION, type CxfAccount, type CxfCollection, type CxfCredential, type CxfEditableField, type CxfHeader, type CxfItem } from "../import/cxf.ts";
import { passkeyToPkcs8 } from "../import/passkeys.ts";
import { openSshEd25519ToPkcs8 } from "../import/sshkeys.ts";
import type { ImportNote } from "../import/types.ts";
import { t } from "../i18n/index.ts";

export interface CxfExportOptions {
  account: { id: string; name: string; email: string };
  vaults: { id: string; name: string; description?: string }[];
  /** the exporting app's RP ID (default "openpassword.app") */
  exporterRpId?: string;
  exporterDisplayName?: string;
}

export interface CxfExportResult {
  header: CxfHeader;
  /** parts of items that couldn't be put in the file */
  warnings: ImportNote[];
}

const b64id = (id: string) => toB64Url(utf8(id));
const secs = (ms: number) => Math.floor(ms / 1000);

const CXF_TYPE: Partial<Record<FieldType, CxfEditableField["fieldType"]>> = {
  concealed: "concealed-string",
  creditCardNumber: "concealed-string",
  sshKey: "concealed-string",
  email: "email",
  date: "date",
  monthYear: "year-month",
};

function editable(f: Pick<Field, "id" | "type" | "value" | "label" | "address">, labelled = false): CxfEditableField {
  const value = f.type === "address" && f.address ? [f.address.street, f.address.city, f.address.state, f.address.zip, f.address.country].filter(Boolean).join(", ") : f.value;
  const out: CxfEditableField = { id: b64id(f.id), fieldType: CXF_TYPE[f.type] ?? "string", value };
  if (labelled && f.label) out.label = f.label;
  return out;
}

const WIFI_OUT: Record<string, string> = { None: "unsecured", WEP: "wep", WPA: "wpa-personal", "WPA2 Personal": "wpa2-personal", "WPA3 Personal": "wpa3-personal" };

export async function exportCxf(items: Item[], o: CxfExportOptions): Promise<CxfExportResult> {
  const warnings: ImportNote[] = [];
  const out: CxfItem[] = [];
  for (const item of items) {
    try {
      out.push(await convert(item, warnings));
    } catch (e) {
      warnings.push({ title: item.title, message: t("Left out: {message}", { message: (e as Error).message }) });
    }
  }
  const collections: CxfCollection[] = o.vaults.map((v) => ({
    id: b64id(v.id),
    title: v.name,
    ...(v.description ? { subtitle: v.description } : {}),
    items: items.filter((i) => i.vaultId === v.id).map((i) => ({ item: b64id(i.id) })),
  }));
  const account: CxfAccount = { id: b64id(o.account.id), username: o.account.name, email: o.account.email, fullName: o.account.name, collections, items: out };
  return {
    header: {
      version: { major: 1, minor: 0 },
      exporterRpId: o.exporterRpId ?? "openpassword.app",
      exporterDisplayName: o.exporterDisplayName ?? "OpenPassword",
      timestamp: secs(Date.now()),
      accounts: [account],
    },
    warnings,
  };
}

async function convert(item: Item, warnings: ImportNote[]): Promise<CxfItem> {
  const used = new Set<string>();
  const creds: CxfCredential[] = [];
  const fields = item.sections.flatMap((s) => s.fields.map((f) => ({ f, section: s.title })));
  const take = (label: string, section?: string) => {
    const hit = fields.find(({ f, section: s }) => !used.has(f.id) && f.label.toLowerCase() === label.toLowerCase() && (section === undefined || s.toLowerCase() === section.toLowerCase()) && (f.value || f.address));
    if (!hit) return undefined;
    used.add(hit.f.id);
    return editable(hit.f);
  };
  const set = (cred: CxfCredential, key: string, v: CxfEditableField | undefined, type?: CxfEditableField["fieldType"]) => {
    if (v && v.value) cred[key] = type ? { ...v, fieldType: type } : v;
  };

  // username + password
  const user = fields.find(({ f }) => f.purpose === "USERNAME" && f.value);
  const pass = fields.find(({ f }) => f.purpose === "PASSWORD" && f.value);
  if (user || pass) {
    const c: CxfCredential = { type: "basic-auth" };
    if (user) {
      c.username = editable(user.f);
      used.add(user.f.id);
    }
    if (pass) {
      c.password = { ...editable(pass.f), fieldType: "concealed-string" };
      used.add(pass.f.id);
    }
    creds.push(c);
  }

  // passkeys
  for (const { f } of fields) {
    if (f.type !== "passkey" || !f.passkey) continue;
    used.add(f.id);
    const p = f.passkey;
    try {
      creds.push({
        type: "passkey",
        credentialId: p.credentialId,
        rpId: p.rpId,
        username: p.userName,
        userDisplayName: p.userDisplayName,
        userHandle: p.userHandle,
        key: toB64Url(await passkeyToPkcs8(p)),
        ...(p.hmac ? { fido2Extensions: { hmacCredentials: { algorithm: "hmac-sha256", credWithUV: toB64Url(fromB64(p.hmac.uv)), credWithoutUV: toB64Url(fromB64(p.hmac.noUv)) } } } : {}),
      });
    } catch {
      warnings.push({ title: item.title, message: t("The passkey for {rpId} couldn't be exported.", { rpId: p.rpId }) });
    }
  }

  // one-time passwords
  for (const { f } of fields) {
    if (f.type !== "otp" || !f.value) continue;
    used.add(f.id);
    const otp = parseOtp(f.value);
    if (!otp) {
      warnings.push({ title: item.title, message: t("The one-time password \"{label}\" isn't a TOTP secret and was left out.", { label: f.label }) });
      continue;
    }
    const c: CxfCredential = { type: "totp", secret: otp.secret, period: otp.period, digits: otp.digits, algorithm: otp.steam ? "steam" : otp.algorithm.replace("-", "").toLowerCase() };
    if (otp.account) c.username = otp.account;
    if (otp.issuer) c.issuer = otp.issuer;
    creds.push(c);
  }

  switch (item.category) {
    case "CREDIT_CARD": {
      const c: CxfCredential = { type: "credit-card" };
      set(c, "number", take("number"), "concealed-string");
      set(c, "fullName", take("cardholder name"));
      set(c, "cardType", take("type"));
      set(c, "verificationNumber", take("verification number"), "concealed-string");
      set(c, "pin", take("PIN"), "concealed-string");
      set(c, "expiryDate", take("expiry date"), "year-month");
      set(c, "validFrom", take("valid from"), "year-month");
      if (Object.keys(c).length > 1) creds.push(c);
      break;
    }
    case "IDENTITY": {
      const n: CxfCredential = { type: "person-name" };
      set(n, "given", take("first name"));
      set(n, "given2", take("initial"));
      set(n, "surname", take("last name"));
      if (Object.keys(n).length > 1) creds.push(n);
      break;
    }
    case "API_CREDENTIAL": {
      const c: CxfCredential = { type: "api-key" };
      set(c, "key", take("credential"), "concealed-string");
      set(c, "username", take("username"));
      set(c, "keyType", take("type"));
      set(c, "url", take("hostname"));
      set(c, "validFrom", take("valid from"), "date");
      set(c, "expiryDate", take("expires"), "date");
      if (Object.keys(c).length > 1) creds.push(c);
      break;
    }
    case "SSH_KEY": {
      const k = fields.find(({ f }) => f.type === "sshKey" && f.value);
      const conv = k ? openSshEd25519ToPkcs8(k.f.value) : null;
      if (k && conv) {
        used.add(k.f.id);
        const c: CxfCredential = { type: "ssh-key", keyType: "ssh-ed25519", privateKey: toB64Url(conv.pkcs8) };
        if (conv.comment) c.keyComment = conv.comment;
        creds.push(c);
      } else if (k) warnings.push({ title: item.title, message: t("Only unencrypted Ed25519 keys can be written as CXF SSH keys: this key was exported as a concealed custom field.") });
      break;
    }
    case "WIRELESS_ROUTER": {
      const c: CxfCredential = { type: "wifi" };
      set(c, "ssid", take("network name"));
      set(c, "passphrase", take("wireless network password"), "concealed-string");
      const sec = take("wireless security");
      if (sec?.value && WIFI_OUT[sec.value]) c.networkSecurityType = { ...sec, fieldType: "wifi-network-security-type", value: WIFI_OUT[sec.value] };
      else if (sec?.value) used.delete(fields.find(({ f }) => b64id(f.id) === sec.id)?.f.id ?? "");
      if (Object.keys(c).length > 1) creds.push(c);
      break;
    }
    case "SOCIAL_SECURITY_NUMBER": {
      const c: CxfCredential = { type: "social-security-number" };
      set(c, "name", take("name"));
      set(c, "number", take("number"), "concealed-string");
      if (Object.keys(c).length > 1) creds.push(c);
      break;
    }
    case "DRIVER_LICENSE": {
      const c: CxfCredential = { type: "drivers-license" };
      set(c, "fullName", take("full name"));
      set(c, "birthDate", take("date of birth"), "date");
      set(c, "licenseNumber", take("number"));
      set(c, "licenseClass", take("license class"));
      set(c, "territory", take("state"), "subdivision-code");
      set(c, "country", take("country"), "country-code");
      if (Object.keys(c).length > 1) creds.push(c);
      break;
    }
    case "PASSPORT": {
      const c: CxfCredential = { type: "passport" };
      set(c, "issuingCountry", take("issuing country"), "country-code");
      set(c, "passportType", take("type"));
      set(c, "passportNumber", take("number"));
      set(c, "fullName", take("full name"));
      set(c, "nationality", take("nationality"));
      set(c, "birthDate", take("date of birth"), "date");
      set(c, "birthPlace", take("place of birth"));
      set(c, "sex", take("sex"));
      set(c, "issueDate", take("issued on"), "date");
      set(c, "expiryDate", take("expiry date"), "date");
      set(c, "issuingAuthority", take("issuing authority"));
      if (Object.keys(c).length > 1) creds.push(c);
      break;
    }
  }

  // the first address → an address credential
  const addr = fields.find(({ f }) => !used.has(f.id) && f.type === "address" && f.address && Object.values(f.address).some(Boolean));
  if (addr?.f.address) {
    used.add(addr.f.id);
    const a = addr.f.address;
    const c: CxfCredential = { type: "address" };
    const s = (value: string, fieldType: CxfEditableField["fieldType"] = "string") => (value ? { fieldType, value } : undefined);
    set(c, "streetAddress", s(a.street));
    set(c, "city", s(a.city));
    set(c, "territory", s(a.state), "subdivision-code");
    set(c, "postalCode", s(a.zip));
    set(c, "country", s(a.country), "country-code");
    if (item.category === "IDENTITY") set(c, "tel", take("default phone"));
    creds.push(c);
  }

  // files can't go in the JSON
  const files = fields.filter(({ f }) => f.type === "file" && f.file);
  for (const { f } of files) used.add(f.id);
  if (files.length) warnings.push({ title: item.title, message: t("{count} file(s) aren't included in CXF exports (use the OpenPassword encrypted export to keep them).", { count: files.length }) });

  // everything else: custom fields, one credential per section
  const bySection = new Map<string, CxfEditableField[]>();
  for (const { f, section } of fields) {
    if (used.has(f.id) || f.type === "passkey" || f.type === "file") continue;
    if (!f.value && !(f.address && Object.values(f.address).some(Boolean))) continue;
    const list = bySection.get(section) ?? [];
    list.push(editable(f, true));
    bySection.set(section, list);
  }
  for (const [section, list] of bySection) creds.push({ type: "custom-fields", ...(section ? { label: section } : {}), fields: list });

  if (item.notes) creds.push({ type: "note", content: { fieldType: "string", value: item.notes } });

  const urls = item.websites.map((w) => w.url).filter(Boolean);
  const out: CxfItem = {
    id: b64id(item.id),
    creationAt: secs(item.createdAt),
    modifiedAt: secs(item.updatedAt),
    title: item.title,
    credentials: creds,
    extensions: [{ name: CXF_OPW_EXTENSION, category: item.category, archived: !!item.archivedAt }],
  };
  if (item.favorite) out.favorite = true;
  if (urls.length) out.scope = { urls, androidApps: [] };
  if (item.tags.length) out.tags = item.tags;
  return out;
}
