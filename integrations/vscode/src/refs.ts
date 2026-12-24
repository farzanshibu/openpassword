/**
 * Finding and reading `opw://<vault>/<item>/[<section>/]<field>[?attribute=… or ?ssh-format=…]` references in text. The same rules
 * as @openpassword/sdk's refs.ts (which the CLI uses to resolve them); the test checks they agree. No values here.
 */
export const SCHEME = "opw://";

export interface Ref {
  vault: string;
  item: string;
  section: string | null;
  field: string;
  attribute: string;
  /** SSH keys: the format opw converts them to */
  sshFormat: string | null;
  raw: string;
}

export interface Found {
  start: number;
  end: number;
  ref: Ref;
}

const ATTRIBUTES = ["value", "otp", "totp", "type", "id", "label", "public-key", "fingerprint"];
const SSH_FORMATS = ["openssh", "pkcs8"];

export function parseRef(text: string): Ref | null {
  const raw = text.trim();
  if (!raw.startsWith(SCHEME)) return null;
  const body = raw.slice(SCHEME.length);
  const q = body.indexOf("?");
  const query = new URLSearchParams(q === -1 ? "" : body.slice(q + 1));
  let segs: string[];
  try {
    segs = (q === -1 ? body : body.slice(0, q)).split("/").map((s) => decodeURIComponent(s));
  } catch {
    return null;
  }
  if (segs.length < 3 || segs.length > 4 || segs.some((s) => !s.trim())) return null;
  for (const k of query.keys()) if (k !== "attribute" && k !== "ssh-format") return null;
  const attribute = (query.get("attribute") ?? "value").toLowerCase();
  if (!ATTRIBUTES.includes(attribute)) return null;
  const sshFormat = query.get("ssh-format")?.toLowerCase() ?? null;
  if (sshFormat !== null && (!SSH_FORMATS.includes(sshFormat) || attribute !== "value")) return null;
  const [vault, item] = segs;
  const [section, field] = segs.length === 4 ? [segs[2], segs[3]] : [null, segs[2]];
  return { vault, item, section, field, attribute, sshFormat, raw };
}

/** `$VAR` in a reference is filled in by opw from its environment, which the extension doesn't do. */
export const usesVariables = (raw: string) => /\$(\{[A-Za-z_]|[A-Za-z_])/.test(raw);

/**
 * Where a reference ends depends on what's around it: the closing quote or `}}`; in config files the end of the line
 * for `KEY=opw://…` and `key: opw://…` (names may contain spaces); otherwise the next space. In a shell script
 * `KEY=opw://… command` the command isn't part of it.
 */
function endOf(line: string, at: number, config: boolean): number {
  const before = line.slice(0, at);
  const quote = before.at(-1);
  if (quote === '"' || quote === "'" || quote === "`") {
    const close = line.indexOf(quote, at);
    if (close !== -1) return close;
  }
  const until = (re: RegExp) => {
    const i = line.slice(at).search(re);
    return i === -1 ? line.length : at + i;
  };
  let end: number;
  if (/\{\{\s*$/.test(before)) end = until(/\}\}/);
  else if (config && /^\s*(?:-\s+)?(?:export\s+)?[A-Za-z_][A-Za-z0-9_.-]*\s*(?:=|:\s)\s*$/.test(before)) end = until(/\s+#|["'`]/);
  else end = until(/[\s"'`,;()[\]<>|{}]/);
  // trailing blanks and sentence punctuation aren't part of it
  while (end > at && /[\s.,:;]/.test(line[end - 1])) end--;
  return end;
}

/** Every complete reference in the text, with its offsets. */
export function findReferences(text: string, o: { config?: boolean } = {}): Found[] {
  const out: Found[] = [];
  if (!text.includes(SCHEME)) return out;
  let offset = 0;
  for (const line of text.split("\n")) {
    for (let at = line.indexOf(SCHEME); at !== -1; ) {
      let end = endOf(line, at, !!o.config);
      // two references on one line
      const next = line.indexOf(SCHEME, at + SCHEME.length);
      if (next !== -1 && next < end) end = endOf(line.slice(0, next).trimEnd(), at, !!o.config);
      const ref = parseRef(line.slice(at, end));
      if (ref) out.push({ start: offset + at, end: offset + at + ref.raw.length, ref });
      at = next;
    }
    offset += line.length + 1;
  }
  return out;
}

/** What `opw item get --format json` says about a field, without its value. */
export interface FieldMeta {
  id: string;
  label: string;
  type: string;
  purpose?: string;
  section: { id: string; label: string };
  reference?: string;
}

const eq = (a: string, b: string) => a.trim().toLowerCase() === b.trim().toLowerCase();
const PSEUDO: Record<string, string> = { notesplain: "notes", notes: "notes", title: "title", website: "website", url: "website" };

/** The field a reference points at, as opw picks it; a string for notes, title and website; null when there's none. */
export function pickField(fields: FieldMeta[], ref: Ref): FieldMeta | string | null {
  const match = (f: FieldMeta) => eq(f.label, ref.field) || f.id === ref.field;
  if (ref.section !== null) return fields.find((f) => (eq(f.section.label, ref.section!) || f.section.id === ref.section) && match(f)) ?? null;
  const found = fields.find(match);
  if (found) return found;
  const k = ref.field.toLowerCase();
  if (k === "username" || k === "password") {
    const f = fields.find((x) => x.purpose === k.toUpperCase());
    if (f) return f;
  }
  return PSEUDO[k] ?? null;
}

/**
 * A reference as text to put in a file: characters that shells and templates treat specially are percent-encoded,
 * and it's quoted when it has spaces or the like, unless it already is inside quotes or `{{ }}`.
 */
export function referenceText(reference: string, before: string): string {
  const safe = reference.replace(/["'`$\\{}<>]/g, (c) => "%" + c.charCodeAt(0).toString(16).toUpperCase().padStart(2, "0"));
  const quoted = /["'`]$/.test(before) || /\{\{\s*$/.test(before);
  return !quoted && /[^\p{L}\p{M}\p{N}_./:%?=@+-]/u.test(safe) ? `"${safe}"` : safe;
}
