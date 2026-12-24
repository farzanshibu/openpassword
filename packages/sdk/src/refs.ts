/**
 * Secret references:  opw://<vault>/<item>/[<section>/]<field>[?attribute=<attribute> or ?ssh-format=<format>]
 *
 *   vault, item     name or id (names are matched case-insensitively; use ids when names are ambiguous)
 *   section, field  label or id. Without a section, the primary section is searched first, then the others.
 *                   Also: "username"/"password" (the item's sign-in fields), "notesPlain" (notes), "title",
 *                   "website"/"url" (primary website).
 *   attribute       value (default) · otp / totp (current one-time code) · type · id · label
 *                   · public-key / fingerprint (SSH keys)
 *   ssh-format      SSH private keys only: openssh or pkcs8, whatever format the key was saved in
 *
 * Segments may be percent-encoded (e.g. %2F for a "/" in a name). `$VAR` and `${VAR}` can be replaced with
 * environment variables before parsing (expandEnv), so one template can serve several environments:
 *   {{ opw://$APP_ENV/database/password }}
 *
 * Shared by the CLI (read, inject, run, plugins) and the SDK client, so both resolve references the same way.
 */
import { SSH_KEY_FORMATS, allFields, convertSshKey, fieldByPurpose, inspectSshKey, isConcealedField, isTemplate, parseOtp, primaryUrl, socialProvider, totp, vaultCan, type Field, type Item, type Section, type SshKeyFormat } from "@openpassword/core";
import { OpenPasswordError, invalid, notFound } from "./errors.ts";
import { findItem, findVault, type Data } from "./lookup.ts";

export const REF_SCHEME = "opw://";

export interface SecretRef {
  vault: string;
  item: string;
  section: string | null;
  field: string;
  attribute: string;
  /** null: as it was saved */
  sshFormat: SshKeyFormat | null;
  raw: string;
}

export const REF_ATTRIBUTES = ["value", "otp", "totp", "type", "id", "label", "public-key", "fingerprint"];

export function parseRef(ref: string): SecretRef {
  const raw = ref.trim();
  if (!raw.startsWith(REF_SCHEME)) throw invalid(`"${raw}" isn't a secret reference`, "References look like opw://<vault>/<item>/[<section>/]<field>");
  const body = raw.slice(REF_SCHEME.length);
  const q = body.indexOf("?");
  const pathPart = q === -1 ? body : body.slice(0, q);
  const query = new URLSearchParams(q === -1 ? "" : body.slice(q + 1));
  let segs: string[];
  try {
    segs = pathPart.split("/").map((s) => decodeURIComponent(s));
  } catch {
    throw invalid(`Invalid percent-encoding in "${raw}"`);
  }
  if (segs.length < 3 || segs.length > 4 || segs.some((s) => !s.trim())) {
    throw invalid(`Invalid secret reference "${raw}"`, "Use opw://<vault>/<item>/<field> or opw://<vault>/<item>/<section>/<field>");
  }
  for (const k of query.keys()) if (k !== "attribute" && k !== "ssh-format") throw invalid(`Unknown parameter "${k}" in "${raw}"`, `Supported: ?attribute=${REF_ATTRIBUTES.join("|")}, ?ssh-format=${SSH_KEY_FORMATS.join("|")}`);
  const attribute = (query.get("attribute") ?? "value").toLowerCase();
  if (!REF_ATTRIBUTES.includes(attribute)) throw invalid(`Unknown attribute "${attribute}" in "${raw}"`, `Use one of: ${REF_ATTRIBUTES.join(", ")}`);
  const format = query.get("ssh-format")?.toLowerCase() ?? null;
  const sshFormat = SSH_KEY_FORMATS.find((f) => f === format) ?? null;
  if (format !== null && !sshFormat) throw invalid(`Unknown SSH key format "${format}" in "${raw}"`, `Use one of: ${SSH_KEY_FORMATS.join(", ")}`);
  if (sshFormat && attribute !== "value") throw invalid(`"ssh-format" can't be combined with "attribute=${attribute}" in "${raw}"`);
  const [vault, item] = segs;
  const [section, field] = segs.length === 4 ? [segs[2], segs[3]] : [null, segs[2]];
  return { vault, item, section, field, attribute, sshFormat, raw };
}

/** Replaces $VAR / ${VAR} with environment variables (unset variables are an error). */
export function expandEnv(s: string, env: Record<string, string | undefined> = typeof process !== "undefined" ? process.env : {}): string {
  return s.replace(/\$(?:\{([A-Za-z_][A-Za-z0-9_]*)\}|([A-Za-z_][A-Za-z0-9_]*))/g, (_m, a: string | undefined, b: string | undefined) => {
    const name = (a ?? b)!;
    const v = env[name];
    if (v === undefined) throw invalid(`The environment variable ${name} (used in a secret reference) isn't set.`);
    return v;
  });
}

export interface Resolved {
  item: Item;
  field: Field | null;
  /** text, or bytes for file fields */
  value: string | Uint8Array;
}

export interface ResolveDeps {
  data: Data;
  /** downloads and decrypts a file field's attachment */
  readFile?: (item: Item, field: Field) => Promise<Uint8Array>;
  /** told about every reference that was resolved (item usage reporting) */
  used?: (item: Item, field: Field | null, attribute: string, name: string) => void;
}

const eq = (a: string, b: string) => a.trim().toLowerCase() === b.trim().toLowerCase();

export function formatAddress(f: Field): string {
  const a = f.address;
  if (!a) return f.value;
  return [a.street, a.city, a.state, a.zip, a.country].filter(Boolean).join(", ");
}

/** "google" or "google:me@gmail.com" for a "Sign in with" field (the same syntax --sign-in-with takes). */
export const signInText = (f: Field) => (f.signIn ? `${socialProvider(f.signIn.provider).id}${f.signIn.account ? `:${f.signIn.account}` : ""}` : "");

function pick(item: Item, ref: SecretRef): Field | null {
  const fields = (list: Field[]) => list.find((f) => eq(f.label, ref.field) || f.id === ref.field);
  if (ref.section !== null) {
    const s = item.sections.find((x) => eq(x.title, ref.section!) || x.id === ref.section);
    if (!s) throw notFound(`No section "${ref.section}" in "${item.title}" (${ref.raw})`);
    return fields(s.fields) ?? null;
  }
  for (const s of item.sections) {
    const f = fields(s.fields);
    if (f) return f;
  }
  if (eq(ref.field, "username")) return fieldByPurpose(item, "USERNAME") ?? null;
  if (eq(ref.field, "password")) return fieldByPurpose(item, "PASSWORD") ?? null;
  return null;
}

export async function resolveRef(deps: ResolveDeps, ref: SecretRef): Promise<Resolved> {
  const r = await lookupRef(deps, ref);
  deps.used?.(r.item, r.field, ref.attribute, ref.field);
  return r;
}

async function lookupRef(deps: ResolveDeps, ref: SecretRef): Promise<Resolved> {
  const vault = findVault(deps.data, ref.vault);
  const item = findItem(deps.data, ref.item, { vault, includeArchived: true });
  const field = pick(item, ref);
  if (!field) {
    if (ref.section === null) {
      const pseudo: Record<string, () => string> = {
        notesplain: () => item.notes,
        notes: () => item.notes,
        title: () => item.title,
        website: () => primaryUrl(item),
        url: () => primaryUrl(item),
      };
      const k = ref.field.toLowerCase();
      if (pseudo[k] && (ref.attribute === "value" || ref.attribute === "label")) return { item, field: null, value: ref.attribute === "label" ? ref.field : pseudo[k]() };
    }
    throw notFound(`No field "${ref.field}" in "${item.title}" (${ref.raw})`, `Fields: ${allFields(item).map((f) => f.label).filter(Boolean).join(", ") || "none"}`);
  }
  // "View and copy passwords" (honoured by the apps, see docs/vault-permissions.md): concealed values and codes.
  const metadata = ["type", "id", "label", "public-key", "fingerprint"].includes(ref.attribute);
  if (!metadata && isConcealedField(field) && !vaultCan(vault, "view_and_copy_passwords")) {
    throw new OpenPasswordError("forbidden", `Your permissions in "${vault.name}" don't include viewing and copying passwords (${ref.raw})`);
  }
  switch (ref.attribute) {
    case "type":
      return { item, field, value: field.type };
    case "id":
      return { item, field, value: field.id };
    case "label":
      return { item, field, value: field.label };
    case "otp":
    case "totp": {
      const p = field.type === "otp" || parseOtp(field.value) ? parseOtp(field.value) : null;
      if (!p) throw notFound(`"${field.label}" in "${item.title}" isn't a one-time password field (${ref.raw})`);
      return { item, field, value: (await totp(p)).code };
    }
    case "public-key":
    case "fingerprint": {
      const info = field.type === "sshKey" ? await inspectSshKey(field.value) : null;
      if (!info) throw notFound(`"${field.label}" in "${item.title}" isn't an SSH key (${ref.raw})`);
      return { item, field, value: ref.attribute === "public-key" ? info.publicKey : info.fingerprint };
    }
  }
  if (ref.sshFormat) {
    if (field.type !== "sshKey" || !field.value) throw notFound(`"${field.label}" in "${item.title}" isn't an SSH key (${ref.raw})`);
    return { item, field, value: await convertSshKey(field.value, ref.sshFormat).catch((e: Error) => Promise.reject(invalid(`${e.message} (${ref.raw})`))) };
  }
  if (field.type === "passkey") throw invalid(`"${field.label}" is a passkey: its private key never leaves OpenPassword (${ref.raw})`);

  if (field.type === "file") {
    if (!field.file || !deps.readFile) throw notFound(`"${field.label}" in "${item.title}" has no file attached (${ref.raw})`);
    return { item, field, value: await deps.readFile(item, field) };
  }
  if (field.type === "address") return { item, field, value: formatAddress(field) };
  if (field.type === "reference") return { item, field, value: field.signIn ? signInText(field) : (field.ref ?? "") };
  return { item, field, value: field.value };
}

/** Resolves a reference to text (files are decoded as UTF-8). */
export async function resolveText(deps: ResolveDeps, ref: string): Promise<string> {
  const r = await resolveRef(deps, parseRef(ref));
  return typeof r.value === "string" ? r.value : new TextDecoder().decode(r.value);
}

const encSeg = (s: string) => s.replace(/%/g, "%25").replace(/\//g, "%2F").replace(/\?/g, "%3F");

/** The shortest secret reference that points at exactly this field. */
export function fieldReference(d: Data, item: Item, section: Section, field: Field): string {
  const vault = d.vaults.find((v) => v.id === item.vaultId);
  const vaultSeg = vault && d.vaults.filter((v) => v.name.toLowerCase() === vault.name.toLowerCase()).length === 1 && vault.name.trim() ? vault.name : item.vaultId;
  const sameTitle = Object.values(d.items).filter((i) => i.vaultId === item.vaultId && !i.trashedAt && !isTemplate(i) && i.title.toLowerCase() === item.title.toLowerCase());
  const itemSeg = sameTitle.length === 1 && !isTemplate(item) && item.title.trim() && item.title !== item.id ? item.title : item.id;
  const label = field.label.trim();
  const main = item.sections[0];
  const labelUniqueIn = (fs: Field[]) => label && fs.filter((f) => f.label.toLowerCase() === label.toLowerCase()).length === 1;
  const fieldSeg = labelUniqueIn(section.fields) ? label : field.id;
  let path: string[];
  if (section === main && labelUniqueIn(main.fields)) path = [vaultSeg, itemSeg, fieldSeg];
  else {
    const titleUnique = section.title.trim() && item.sections.filter((s) => s.title.toLowerCase() === section.title.toLowerCase()).length === 1;
    path = [vaultSeg, itemSeg, titleUnique ? section.title : section.id, fieldSeg];
  }
  return REF_SCHEME + path.map(encSeg).join("/");
}
