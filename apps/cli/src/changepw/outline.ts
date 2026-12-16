/**
 * What a model may see of a page: the outline the page script made (page.ts), reduced and sanitized here, in this
 * process, before anything leaves it.
 *
 * - No field values: the page script never reads them (only whether a field has one).
 * - Known secrets are replaced wherever they appear in page text: the current password, every new password
 *   generated, one-time codes, and the username (unless the person allowed it), case-insensitively.
 * - Email addresses and runs of 6+ digits are replaced too (account names, codes, phone numbers).
 * - URLs are reduced to a path on the site, without query or fragment, and with token-like segments replaced;
 *   links to other sites to their host.
 * - Invisible and control characters are removed, and every string is cut short.
 *
 * `assertNoSecrets` is the last check on the serialized request, whatever built it.
 */
import { clean } from "../mcp/exposure.ts";
import type { Outline } from "./page.ts";

export interface ModelField {
  id: string;
  type: string;
  label?: string;
  name?: string;
  autocomplete?: string;
  placeholder?: string;
  hint?: string;
  form?: string;
  required?: true;
  filled: boolean;
  invalid?: true;
}

export interface ModelButton {
  id: string;
  text: string;
  form?: string;
  submit?: true;
  disabled?: true;
}

export interface ModelLink {
  id: string;
  text: string;
  /** a link on this site: its path */
  path?: string;
  /** a link to another site: its host (it can't be followed) */
  external?: string;
}

export interface ModelView {
  site: string;
  path: string;
  status?: number;
  title: string;
  headings: string[];
  messages: string[];
  texts: string[];
  fields: ModelField[];
  buttons: ModelButton[];
  links: ModelLink[];
  captcha?: true;
  frames?: string[];
}

export interface Secrets {
  /** values that must never leave: passwords, codes, and the username unless allowed */
  values: string[];
}

const EMAIL = /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g;
const DIGITS = /\d{6,}/g;
const escapeRe = (s: string) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

/** The strings to look for: each secret, and for an email address its part before the @. */
export function secretForms(values: string[]): string[] {
  const out = new Set<string>();
  for (const v of values) {
    if (!v || v.length < 3) continue;
    out.add(v);
    const at = v.indexOf("@");
    if (at >= 3) out.add(v.slice(0, at));
  }
  // longest first, so a secret that contains another is replaced whole
  return [...out].sort((a, b) => b.length - a.length);
}

/** Page text, made safe: secrets, emails and long numbers replaced, invisible characters removed, cut to `max`. */
export function redact(text: string, secrets: Secrets, max = 200): string {
  let s = text;
  for (const v of secretForms(secrets.values)) s = s.replace(new RegExp(escapeRe(v), "gi"), "[hidden]");
  s = s.replace(EMAIL, "[email]").replace(DIGITS, "[number]");
  return clean(s, max);
}

/** A segment that looks like a token, an id or a code rather than a word. */
const tokenLike = (seg: string) => seg.length >= 16 || (/\d/.test(seg) && /[a-z]/i.test(seg) && seg.length >= 8) || /^\d{4,}$/.test(seg);

/** A URL on the site as a path only (no query, no fragment), with tokens and secrets replaced. */
export function sanitizePath(url: string, secrets: Secrets): string {
  let u: URL;
  try {
    u = new URL(url);
  } catch {
    return "/";
  }
  const segs = u.pathname.split("/").map((seg) => {
    let d = seg;
    try {
      d = decodeURIComponent(seg);
    } catch {
      /* keep it encoded */
    }
    return tokenLike(d) ? ":id" : redact(d, secrets, 60);
  });
  return segs.join("/") || "/";
}

export interface ViewOptions {
  /** is a URL on the site being changed (the policy's check) */
  sameSite: (url: string) => boolean;
  secrets: Secrets;
}

export function modelView(o: Outline, opts: ViewOptions): ModelView {
  const r = (s: string, max = 200) => redact(s, opts.secrets, max);
  const host = (() => {
    try {
      return new URL(o.url).host;
    } catch {
      return "";
    }
  })();
  const opt = <T>(v: T | undefined | "" | false) => (v ? v : undefined);
  const fields: ModelField[] = o.controls.map((c) => ({
    id: c.id,
    type: c.type,
    label: opt(r(c.label, 120)),
    name: opt(r(c.name, 60)),
    autocomplete: opt(r(c.autocomplete, 40)),
    placeholder: opt(r(c.placeholder, 60)),
    hint: opt(r(c.hint, 160)),
    form: opt(c.form ?? undefined),
    required: c.required ? true : undefined,
    filled: c.filled,
    invalid: c.invalid ? true : undefined,
  }));
  const buttons: ModelButton[] = [];
  const links: ModelLink[] = [];
  const here = o.url.split("#")[0];
  for (const a of o.actions) {
    const text = r(a.text, 80);
    // a link within this page ("#…") acts like a button
    if (a.kind === "link" && a.href && !/^javascript:/i.test(a.href) && a.href.split("#")[0] !== here) {
      if (opts.sameSite(a.href)) links.push({ id: a.id, text, path: sanitizePath(a.href, opts.secrets) });
      else {
        let ext = "";
        try {
          ext = new URL(a.href).host;
        } catch {
          continue;
        }
        links.push({ id: a.id, text, external: r(ext, 80) });
      }
    } else buttons.push({ id: a.id, text, form: opt(a.form ?? undefined), submit: a.submit ? true : undefined, disabled: a.disabled ? true : undefined });
  }
  return JSON.parse(
    JSON.stringify({
      site: r(host, 120),
      path: sanitizePath(o.url, opts.secrets),
      status: o.status && o.status !== 200 ? o.status : undefined,
      title: r(o.title, 120),
      headings: o.headings.map((h) => r(h, 120)),
      messages: o.messages.map((m) => r(m, 300)),
      texts: o.texts.map((t) => r(t, 160)),
      fields,
      buttons,
      links,
      captcha: o.captcha ? true : undefined,
      frames: o.frames.length ? o.frames.map((f) => r(f, 80)) : undefined,
    } satisfies ModelView),
  ) as ModelView;
}

/** Thrown when a request to a model would have carried a secret. Its message never contains the secret. */
export class SecretLeakError extends Error {}

/**
 * The last check before a request leaves: none of the secrets in it, as is, JSON-escaped, URL-encoded or base64,
 * in any letter case.
 */
export function assertNoSecrets(payload: string, secrets: Secrets) {
  const hay = payload.toLowerCase();
  for (const v of secretForms(secrets.values)) {
    if (v.length < 4) continue;
    const forms = [v, JSON.stringify(v).slice(1, -1), encodeURIComponent(v), Buffer.from(v).toString("base64").replace(/=+$/, "")];
    if (forms.some((f) => f.length >= 4 && hay.includes(f.toLowerCase()))) {
      throw new SecretLeakError("OpenPassword stopped a request to the model because it would have contained a secret value. Nothing was sent.");
    }
  }
}
