/**
 * Building and changing items from simple inputs: field assignments, JSON templates and "Sign in with …"
 * methods. Shared by `opw item create/edit` and the SDK's items.create/update, so both produce the same items as
 * the apps.
 *
 * Assignment syntax (CLI):  [<section>.]<field>[[<type>]]=<value>
 *
 *   username=alice                      sets the "username" field (template fields are matched by label)
 *   'password[password]=s3cr3t'         sets/creates a concealed field
 *   'Server.port[text]=5432'            a field in the "Server" section (created when missing)
 *   'contract[file]=./contract.pdf'     attaches a file (through the uploadFile hook)
 *   'old field[delete]'                 removes a field (no "=" needed)
 *   'notesPlain=Some notes'             the item's notes
 *
 * Escape ".", "=", "[", "]" or "\" in names with a backslash. Types: text, password (concealed), email, url,
 * phone, date (YYYY-MM-DD), monthYear (YYYY-MM or MM/YYYY), otp, address ("street, city, state, zip, country"),
 * menu, multiline, sshKey, creditCardNumber, creditCardType, reference (another item), file (a path), delete.
 * Passkeys can't be created, changed or removed this way.
 */
import {
  CATEGORY_MAP,
  SOCIAL_PROVIDERS,
  findProviderAccountItem,
  hostname,
  newId,
  parseOtp,
  signInWithField,
  socialProvider,
  type Address,
  type CategoryId,
  type Field,
  type FieldPurpose,
  type FieldType,
  type FileRef,
  type Item,
} from "@openpassword/core";
import { OpenPasswordError, invalid, notFound } from "./errors.ts";

export interface Assignment {
  section: string | null;
  label: string;
  type: string | null;
  value: string;
  /** structured values from JSON templates */
  address?: Partial<Address>;
  options?: string[];
  purpose?: FieldPurpose;
  /** a "Sign in with …" field (type reference) */
  signIn?: { provider: string; account?: string };
  /** the original text, for error messages */
  raw: string;
}

const TYPE_ALIASES: Record<string, FieldType | "delete" | "passkey"> = {
  text: "text",
  string: "text",
  password: "concealed",
  concealed: "concealed",
  secret: "concealed",
  email: "email",
  url: "url",
  link: "url",
  phone: "phone",
  date: "date",
  monthyear: "monthYear",
  month: "monthYear",
  otp: "otp",
  totp: "otp",
  address: "address",
  menu: "menu",
  multiline: "multiline",
  sshkey: "sshKey",
  ssh: "sshKey",
  creditcardnumber: "creditCardNumber",
  ccnum: "creditCardNumber",
  creditcardtype: "creditCardType",
  cctype: "creditCardType",
  reference: "reference",
  file: "file",
  delete: "delete",
  passkey: "passkey",
};

export function fieldTypeOf(name: string): FieldType | "delete" {
  const t = TYPE_ALIASES[name.toLowerCase().replace(/[^a-z]/g, "")];
  if (!t) throw invalid(`Unknown field type "${name}"`, `Types: ${[...new Set(Object.values(TYPE_ALIASES))].filter((x) => x !== "passkey").join(", ")}`);
  if (t === "passkey") throw invalid("Passkeys can't be created or changed here.", "Save passkeys with the browser extension or the apps.");
  return t;
}

export function parseAssignment(s: string): Assignment {
  const parts: string[] = [];
  let cur = "";
  let type: string | null = null;
  let i = 0;
  let sawEq = false;
  while (i < s.length) {
    const ch = s[i];
    if (ch === "\\" && i + 1 < s.length) {
      cur += s[i + 1];
      i += 2;
      continue;
    }
    if (ch === "=") {
      sawEq = true;
      break;
    }
    if (type !== null) throw invalid(`Invalid assignment "${nameOf(s)}": the [type] must come right before "="`);
    if (ch === ".") {
      parts.push(cur);
      cur = "";
      i++;
      continue;
    }
    if (ch === "[") {
      const end = s.indexOf("]", i);
      if (end === -1) throw invalid(`Invalid assignment "${nameOf(s)}": missing "]"`);
      type = s.slice(i + 1, end).trim();
      i = end + 1;
      continue;
    }
    cur += ch;
    i++;
  }
  parts.push(cur);
  if (!sawEq && type?.toLowerCase() !== "delete") throw invalid(`Invalid assignment "${nameOf(s)}": expected <field>=<value>`, `For example: username=alice  'password[password]=…'  'Section.field[text]=…'`);
  if (parts.length > 2) throw invalid(`Invalid assignment "${nameOf(s)}": use <section>.<field>, and escape other dots as "\\."`);
  const [section, label] = parts.length === 2 ? [parts[0].trim(), parts[1].trim()] : [null, parts[0].trim()];
  if (!label) throw invalid(`Invalid assignment "${nameOf(s)}": missing field name`);
  return { section, label, type: type || null, value: sawEq ? s.slice(i + 1) : "", raw: s };
}

/** the part of an assignment before its value, for error messages */
const nameOf = (assignment: string) => (assignment.includes("=") ? `${assignment.slice(0, assignment.indexOf("="))}=…` : assignment);

export interface ApplyHooks {
  /** uploads a file (a path, or whatever the caller understands) encrypted with the item's vault key */
  uploadFile?: (path: string) => Promise<FileRef>;
  /** resolves another item by name or id, for reference fields */
  resolveReference?: (query: string) => { id: string; title: string };
}

const eq = (a: string, b: string) => a.trim().toLowerCase() === b.trim().toLowerCase();

export function parseAddress(v: string): Address {
  const p = v.split(",").map((x) => x.trim());
  if (p.length > 5) throw invalid("Invalid address", `Use "street, city, state, zip, country"`);
  return { street: p[0] ?? "", city: p[1] ?? "", state: p[2] ?? "", zip: p[3] ?? "", country: p[4] ?? "" };
}

export function normalizeMonthYear(v: string): string {
  const t = v.trim();
  if (!t) return "";
  let m = /^(\d{4})-(\d{1,2})$/.exec(t);
  if (m) return `${m[1]}-${m[2].padStart(2, "0")}`;
  m = /^(\d{1,2})\s*\/\s*(\d{2}|\d{4})$/.exec(t);
  if (m) return `${m[2].length === 2 ? "20" + m[2] : m[2]}-${m[1].padStart(2, "0")}`;
  throw invalid("Invalid month", "Use YYYY-MM or MM/YYYY.");
}

function checkValue(type: FieldType, value: string, label: string): string {
  if (!value) return value;
  switch (type) {
    case "otp":
      if (!parseOtp(value)) throw invalid(`"${label}" needs an otpauth://totp/… URI or a base32 secret.`);
      return value.trim();
    case "date":
      if (!/^\d{4}-\d{2}-\d{2}$/.test(value.trim()) || Number.isNaN(Date.parse(value.trim()))) throw invalid(`Invalid date for "${label}"`, "Use YYYY-MM-DD.");
      return value.trim();
    case "monthYear":
      return normalizeMonthYear(value);
    case "email":
      if (!/^[^\s@]+@[^\s@]+$/.test(value.trim())) throw invalid(`Invalid email address for "${label}"`);
      return value.trim();
    case "creditCardNumber":
      return value.replace(/[\s-]/g, "");
    default:
      return value;
  }
}

/** Applies assignments (in order) to an item, as `item create` and `item edit` do. */
export async function applyAssignments(item: Item, list: Assignment[], hooks: ApplyHooks = {}) {
  for (const a of list) await applyOne(item, a, hooks);
}

async function applyOne(item: Item, a: Assignment, hooks: ApplyHooks) {
  if (a.signIn) {
    const ref = a.value ? hooks.resolveReference?.(a.value).id : undefined;
    applySignIn(item, { provider: a.signIn.provider, account: a.signIn.account, ref });
    return;
  }
  if (a.section === null && /^notes(plain)?$/i.test(a.label) && !findField(item, null, a.label)) {
    if (a.type && fieldTypeOf(a.type) === "delete") item.notes = "";
    else item.notes = a.value;
    return;
  }
  const type = a.type ? fieldTypeOf(a.type) : null;
  let section = a.section === null || a.section === "" ? null : item.sections.find((s) => eq(s.title, a.section!) || s.id === a.section);
  if (a.section && !section) {
    if (type === "delete") throw invalid(`No section "${a.section}" in "${item.title || "this item"}"`);
    section = { id: newId(), title: a.section, fields: [] };
    item.sections.push(section);
  }
  const found = findField(item, section ?? null, a.label);
  if (type === "delete") {
    if (!found) throw invalid(`No field "${a.label}" to delete in "${item.title || "this item"}"`);
    if (found.field.type === "passkey") throw invalid("Passkeys can't be removed here.", "Remove passkeys in the browser extension or the apps.");
    found.section.fields = found.section.fields.filter((f) => f !== found.field);
    if (found.section !== item.sections[0] && !found.section.fields.length) item.sections = item.sections.filter((s) => s !== found.section);
    return;
  }
  let field: Field;
  if (found) {
    field = found.field;
    if (field.type === "passkey") throw invalid(`"${field.label}" is a passkey: passkeys can't be changed here.`);
    if (type && type !== field.type) {
      field.type = type;
      if (type !== "address") delete field.address;
      if (type !== "file") delete field.file;
      if (type !== "reference") {
        delete field.ref;
        delete field.signIn;
      }
    }
  } else {
    const t: FieldType = type ?? (/^password$/i.test(a.label) ? "concealed" : "text");
    field = { id: newId(), type: t, label: a.label, value: "" };
    (section ?? item.sections[0]).fields.push(field);
  }
  if (a.purpose && !field.purpose) field.purpose = a.purpose;
  if (a.options?.length) field.options = a.options;
  await setValue(field, a, hooks);
}

async function setValue(field: Field, a: Assignment, hooks: ApplyHooks) {
  switch (field.type) {
    case "address":
      field.address = a.address ? { street: "", city: "", state: "", zip: "", country: "", ...a.address } : parseAddress(a.value);
      field.value = "";
      return;
    case "file": {
      if (!a.value) {
        delete field.file;
        field.value = "";
        return;
      }
      if (!hooks.uploadFile) throw invalid(`Can't attach files here ("${a.raw}")`);
      field.file = await hooks.uploadFile(a.value);
      field.value = field.file.name;
      return;
    }
    case "reference": {
      if (!a.value) {
        delete field.ref;
        if (!field.signIn) field.value = "";
        return;
      }
      if (!hooks.resolveReference) throw invalid(`Can't link items here ("${a.raw}")`);
      const ref = hooks.resolveReference(a.value);
      field.ref = ref.id;
      if (!field.signIn) field.value = ref.title;
      return;
    }
    case "menu":
      if (field.options?.length && a.value && !field.options.some((o) => eq(o, a.value))) {
        throw invalid(`That isn't an option for "${field.label}"`, `Options: ${field.options.filter(Boolean).join(", ")}`);
      }
      field.value = field.options?.find((o) => eq(o, a.value)) ?? a.value;
      return;
    default:
      field.value = checkValue(field.type, a.value, field.label);
  }
}

/** Finds a field by label or id: in the given section, else the primary section first, then the others. */
export function findField(item: Pick<Item, "sections">, section: Item["sections"][number] | null, label: string) {
  const match = (f: Field) => eq(f.label, label) || f.id === label;
  const sections = section ? [section] : item.sections;
  for (const s of sections) {
    const f = s.fields.find(match);
    if (f) return { section: s, field: f };
  }
  return null;
}

// ───────────────────────────── "Sign in with …" ─────────────────────────────

export interface SignInSpec {
  /** provider id or name: google, apple, microsoft, github, … (unknown names are kept as custom providers) */
  provider: string;
  /** the account used at the provider, e.g. me@gmail.com */
  account?: string;
  /** id of the item for that provider account */
  ref?: string;
}

/** google → google, "Microsoft 365" → microsoft, twitter → x; anything else is a custom provider. */
export function providerId(input: string): string {
  const t = input.trim().toLowerCase();
  if (!t) throw invalid("Name the provider, e.g. google, apple, microsoft or github.");
  const hit = SOCIAL_PROVIDERS.find((p) => p.id === t || p.name.toLowerCase() === t || p.aliases.includes(t));
  if (hit) return hit.id;
  if (!/^[a-z0-9][a-z0-9 ._-]{0,39}$/.test(t)) throw invalid(`"${input}" isn't a valid provider name.`, `Known providers: ${SOCIAL_PROVIDERS.map((p) => p.id).join(", ")}`);
  return t;
}

/** "google" or "google:me@gmail.com" */
export function parseSignInWith(spec: string): SignInSpec {
  const i = spec.indexOf(":");
  const provider = providerId(i === -1 ? spec : spec.slice(0, i));
  const account = i === -1 ? undefined : spec.slice(i + 1).trim() || undefined;
  return { provider, account };
}

const sameAccount = (a?: string, b?: string) => (a ?? "").trim().toLowerCase() === (b ?? "").trim().toLowerCase();

/** Adds a sign-in method, or completes an existing one for the same provider (account, linked item). Returns its field. */
export function applySignIn(item: Item, spec: SignInSpec): Field {
  const id = providerId(spec.provider);
  for (const s of item.sections) {
    for (const f of s.fields) {
      if (f.type !== "reference" || !f.signIn || socialProvider(f.signIn.provider).id !== id) continue;
      if (f.signIn.account && spec.account && !sameAccount(f.signIn.account, spec.account)) continue;
      if (spec.account) f.signIn = { ...f.signIn, account: spec.account.trim() };
      if (spec.ref) f.ref = spec.ref;
      return f;
    }
  }
  const field = signInWithField(id, spec.account, spec.ref);
  if (!item.sections.length) item.sections.push({ id: "main", title: "", fields: [] });
  item.sections[0].fields.push(field);
  return field;
}

/** Removes sign-in methods for a provider (only the given account's, when one is given). */
export function removeSignIn(item: Item, spec: SignInSpec) {
  const id = providerId(spec.provider);
  let removed = 0;
  for (const s of item.sections) {
    const before = s.fields.length;
    s.fields = s.fields.filter((f) => !(f.type === "reference" && f.signIn && socialProvider(f.signIn.provider).id === id && (!spec.account || sameAccount(f.signIn.account, spec.account))));
    removed += before - s.fields.length;
  }
  if (!removed) throw notFound(`"${item.title || "This item"}" doesn't sign in with ${socialProvider(id).name}${spec.account ? ` (${spec.account})` : ""}.`);
}

const usernameOf = (item: Item) => item.sections.flatMap((s) => s.fields).find((f) => f.purpose === "USERNAME" && f.value)?.value;

/** The provider an account item belongs to (from its website), for linking with --sign-in-with-item. */
export function providerOfItem(item: Item): string | null {
  for (const w of item.websites) {
    const host = w.url ? hostname(w.url).toLowerCase() : "";
    const p = host ? SOCIAL_PROVIDERS.find((x) => x.accountDomains.some((d) => host === d || host.endsWith(`.${d}`))) : undefined;
    if (p) return p.id;
  }
  return null;
}

/** A sign-in method that links to an existing provider account item (your Google login, say). */
export function signInFromItem(target: Item, provider?: string): SignInSpec {
  const p = provider ? providerId(provider) : providerOfItem(target);
  if (!p) throw invalid(`Can't tell which provider "${target.title}" is an account for.`, "Name it too, e.g. --sign-in-with google --sign-in-with-item \"" + target.title + "\".");
  return { provider: p, account: usernameOf(target), ref: target.id };
}

/** Provider account items that could be linked (for suggestions when there's more than one). */
export function providerAccountCandidates(items: Item[], provider: string): Item[] {
  const p = socialProvider(providerId(provider));
  if (!p.accountDomains.length) return [];
  return items.filter((it) => !it.trashedAt && it.category === "LOGIN" && it.websites.some((w) => {
    const host = w.url ? hostname(w.url).toLowerCase() : "";
    return !!host && p.accountDomains.some((d) => host === d || host.endsWith(`.${d}`));
  }));
}

/**
 * Applies sign-in methods to an item. Without an explicit item, the provider account item is linked when it can
 * be found unambiguously (findProviderAccountItem). Returns, for each, the candidates when it couldn't be linked.
 */
export function applySignInWith(item: Item, specs: SignInSpec[], allItems: Item[]): { spec: SignInSpec; candidates: Item[] }[] {
  const out: { spec: SignInSpec; candidates: Item[] }[] = [];
  for (const raw of specs) {
    const spec = { ...raw, provider: providerId(raw.provider) };
    const others = allItems.filter((i) => i.id !== item.id);
    if (!spec.ref) spec.ref = findProviderAccountItem(others, spec.provider, spec.account)?.id;
    const field = applySignIn(item, spec);
    // an existing method may already be linked (or carry the account)
    spec.ref = field.ref;
    spec.account = field.signIn?.account ?? spec.account;
    out.push({ spec, candidates: spec.ref ? [] : providerAccountCandidates(others, spec.provider) });
  }
  return out;
}


// ───────────────────────────── JSON templates ─────────────────────────────

export interface TemplateField {
  section?: string | { id?: string; label?: string; title?: string } | null;
  label: string;
  type?: string;
  value?: string | null;
  purpose?: FieldPurpose;
  options?: string[];
  address?: Partial<Address>;
  signIn?: { provider: string; account?: string } | null;
}

export interface ItemTemplate {
  title?: string;
  category?: string;
  vault?: string | { id?: string; name?: string };
  favorite?: boolean;
  tags?: string[];
  notes?: string;
  urls?: (string | { url: string; label?: string; primary?: boolean })[];
  fields?: TemplateField[];
  sections?: { title?: string; label?: string; fields: TemplateField[] }[];
  /**
   * "Sign in with …": "google", "google:me@gmail.com", or { provider, account?, item? } — item being the provider
   * account item's name or id. The shape `item get --format json` prints ({ provider: { id }, item: { id } }) works too.
   */
  signInWith?: (string | { provider: string | { id: string }; account?: string | null; item?: string | { id: string } | null })[];
}

/** Template fields as assignments (sections may be given per field or as nested "sections"). */
export function templateAssignments(t: ItemTemplate): Assignment[] {
  const out: Assignment[] = [];
  const add = (f: TemplateField, sectionTitle: string | null) => {
    if (!f || typeof f.label !== "string" || !f.label.trim()) throw invalid('Every template field needs a "label".');
    if (f.type === "passkey") return; // shown in item JSON, never written
    if (f.signIn) {
      out.push({ section: sectionTitle, label: f.label, type: "reference", value: f.value ?? "", signIn: { provider: f.signIn.provider, account: f.signIn.account }, raw: JSON.stringify({ label: f.label, signIn: f.signIn }) });
      return;
    }
    if ((f.value === null || f.value === undefined) && !f.address && f.type !== "delete") return; // concealed values that weren't revealed, empty template fields
    out.push({
      section: sectionTitle,
      label: f.label,
      type: f.type ?? null,
      value: f.value ?? "",
      address: f.address,
      options: f.options,
      purpose: f.purpose,
      raw: JSON.stringify({ label: f.label, type: f.type }),
    });
  };
  const sectionOf = (s: TemplateField["section"]) => (s == null ? null : typeof s === "string" ? s || null : s.label || s.title || null);
  for (const f of t.fields ?? []) add(f, sectionOf(f.section));
  for (const s of t.sections ?? []) for (const f of s.fields ?? []) add(f, s.title || s.label || null);
  return out;
}

/** A template's sign-in methods, with `item` (a name or id) left for the caller to resolve. */
export function templateSignIns(t: ItemTemplate): (SignInSpec & { item?: string })[] {
  return (t.signInWith ?? []).map((s) => {
    if (typeof s === "string") return parseSignInWith(s);
    const provider = typeof s?.provider === "string" ? s.provider : s?.provider?.id;
    if (typeof provider !== "string") throw invalid('Each "signInWith" entry needs a "provider".');
    const item = typeof s.item === "string" ? s.item : (s.item?.id ?? undefined);
    return { provider: providerId(provider), account: s.account?.trim() || undefined, item };
  });
}

/** An empty JSON template for a category (what `opw item template get` prints). */
export function templateFor(categoryId: CategoryId) {
  const def = CATEGORY_MAP[categoryId];
  if (!def) throw new OpenPasswordError("invalid", `Unknown category "${categoryId}"`);
  const fields: Record<string, unknown>[] = [];
  const add = (section: string | null, f: { label: string; type: string; purpose?: string; options?: string[] }) => {
    const e: Record<string, unknown> = { section, label: f.label, type: f.type, value: "" };
    if (f.purpose) e.purpose = f.purpose;
    if (f.options) e.options = f.options;
    if (f.type === "address") e.address = { street: "", city: "", state: "", zip: "", country: "" };
    fields.push(e);
  };
  for (const f of def.fields) add(null, f);
  for (const s of def.sections) for (const f of s.fields) add(s.title, f);
  return {
    title: "",
    category: def.id,
    vault: "",
    favorite: false,
    tags: [] as string[],
    notes: "",
    urls: def.website ? [""] : ([] as string[]),
    ...(def.website ? { signInWith: [] as string[] } : {}),
    fields,
  };
}
