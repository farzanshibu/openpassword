/**
 * API keys that a vendor's website shows right after making them. Only well-known formats that are unmistakable, only
 * on that vendor's own pages (its registrable domain, its console's host, the pages where keys are made), so nothing
 * is ever offered on a page that merely mentions a key. Pure text functions, tested in apikeys.test.ts.
 */
import { parseUrl } from "./match.ts";
import { registrableDomain } from "./psl.ts";

/** the item's "type" menu in API Credentials */
export type ApiKeyType = "api key" | "bearer" | "other";

export interface ApiVendor {
  id: string;
  name: string;
  /** the vendor's registrable domains */
  domains: string[];
  /** which of their hosts show new keys */
  hosts: RegExp;
  /** the pages for keys there */
  path?: RegExp;
  /** the whole key, anchored */
  key: RegExp;
  type: ApiKeyType;
  /** where the key is used */
  hostname: string;
}

const VENDORS: ApiVendor[] = [
  { id: "github", name: "GitHub", domains: ["github.com"], hosts: /^github\.com$/, path: /\/settings\//, key: /^(?:gh[pousr]_[A-Za-z0-9]{36,251}|github_pat_[A-Za-z0-9]{22}_[A-Za-z0-9]{59})$/, type: "bearer", hostname: "api.github.com" },
  { id: "gitlab", name: "GitLab", domains: ["gitlab.com"], hosts: /^gitlab\.com$/, path: /\/-\/(?:user_settings|profile|settings|runners|clusters)(?:\/|$)/, key: /^gl(?:pat|dt|rt|cbt|ptt|agent|soat)-[A-Za-z0-9_-]{20,64}(?:\.[A-Za-z0-9]{2}\.[A-Za-z0-9]{9})?$/, type: "bearer", hostname: "gitlab.com" },
  { id: "openai", name: "OpenAI", domains: ["openai.com"], hosts: /^platform\.openai\.com$/, path: /api-?keys|admin-?keys|service-?accounts|settings/, key: /^sk-(?:(?:proj|svcacct|admin)-)?[A-Za-z0-9_-]{20,100}T3BlbkFJ[A-Za-z0-9_-]{20,100}$/, type: "bearer", hostname: "api.openai.com" },
  { id: "anthropic", name: "Anthropic", domains: ["anthropic.com", "claude.com"], hosts: /^(?:console\.anthropic\.com|platform\.claude\.com|console\.claude\.com)$/, path: /keys/, key: /^sk-ant-(?:api|admin)\d{2}-[A-Za-z0-9_-]{80,120}$/, type: "api key", hostname: "api.anthropic.com" },
  { id: "stripe", name: "Stripe", domains: ["stripe.com"], hosts: /^dashboard\.stripe\.com$/, key: /^(?:(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{24,247}|whsec_[A-Za-z0-9]{32,64})$/, type: "bearer", hostname: "api.stripe.com" },
  { id: "npm", name: "npm", domains: ["npmjs.com"], hosts: /^(?:www\.)?npmjs\.com$/, path: /\/tokens/, key: /^npm_[A-Za-z0-9]{36}$/, type: "bearer", hostname: "registry.npmjs.org" },
  { id: "slack", name: "Slack", domains: ["slack.com"], hosts: /^api\.slack\.com$/, path: /^\/apps(?:\/|$)/, key: /^(?:xox[abpr]-(?:\d+-){1,3}[A-Za-z0-9]{24,64}|xapp-\d-[A-Z0-9]+-\d+-[a-f0-9]{64})$/, type: "bearer", hostname: "slack.com" },
  { id: "google", name: "Google", domains: ["google.com"], hosts: /^(?:console\.cloud\.google\.com|console\.developers\.google\.com|aistudio\.google\.com)$/, path: /credentials|auth\/clients|api-?keys?/, key: /^(?:AIza[A-Za-z0-9_-]{35}|GOCSPX-[A-Za-z0-9_-]{28})$/, type: "api key", hostname: "googleapis.com" },
  { id: "digitalocean", name: "DigitalOcean", domains: ["digitalocean.com"], hosts: /^cloud\.digitalocean\.com$/, path: /\/api/, key: /^do[opr]_v1_[a-f0-9]{64}$/, type: "bearer", hostname: "api.digitalocean.com" },
  { id: "sendgrid", name: "SendGrid", domains: ["sendgrid.com"], hosts: /^app\.sendgrid\.com$/, path: /api_keys/, key: /^SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}$/, type: "bearer", hostname: "api.sendgrid.com" },
  { id: "huggingface", name: "Hugging Face", domains: ["huggingface.co"], hosts: /^huggingface\.co$/, path: /^\/settings\/tokens/, key: /^hf_[A-Za-z0-9]{34,40}$/, type: "bearer", hostname: "huggingface.co" },
  { id: "pypi", name: "PyPI", domains: ["pypi.org"], hosts: /^(?:test\.)?pypi\.org$/, path: /^\/manage\//, key: /^pypi-AgE[A-Za-z0-9_-]{80,400}$/, type: "bearer", hostname: "upload.pypi.org" },
  { id: "docker", name: "Docker Hub", domains: ["docker.com"], hosts: /^(?:app|hub)\.docker\.com$/, path: /settings|tokens/, key: /^dckr_(?:pat|oat)_[A-Za-z0-9_-]{27,40}$/, type: "bearer", hostname: "hub.docker.com" },
  { id: "linear", name: "Linear", domains: ["linear.app"], hosts: /^linear\.app$/, path: /\/settings\//, key: /^lin_(?:api|oauth)_[A-Za-z0-9]{40,64}$/, type: "api key", hostname: "api.linear.app" },
  { id: "groq", name: "Groq", domains: ["groq.com"], hosts: /^console\.groq\.com$/, path: /keys/, key: /^gsk_[A-Za-z0-9]{52}$/, type: "bearer", hostname: "api.groq.com" },
  { id: "openrouter", name: "OpenRouter", domains: ["openrouter.ai"], hosts: /^openrouter\.ai$/, path: /keys/, key: /^sk-or-v1-[a-f0-9]{64}$/, type: "bearer", hostname: "openrouter.ai" },
  // the secret half has no format of its own: it only counts beside the access key id (see pick)
  { id: "aws", name: "AWS", domains: ["amazon.com", "amazonaws.cn", "amazonaws-us-gov.com"], hosts: /^(?:[a-z0-9-]+\.)*console\.(?:aws\.amazon\.com|amazonaws\.cn|amazonaws-us-gov\.com)$/, path: /\/iam/, key: /^[A-Za-z0-9/+]{40}$/, type: "other", hostname: "amazonaws.com" },
];
const AWS_ID = /^AKIA[A-Z2-7]{16}$/;

/** The vendor whose key pages this is (`anyPage`: whose host); null everywhere else (and on plain http). */
export function apiVendor(url: string, anyPage = false): ApiVendor | null {
  const u = parseUrl(url);
  if (!u || u.protocol !== "https:" || u.port) return null;
  const host = u.hostname.toLowerCase();
  const site = registrableDomain(host);
  const at = `${u.pathname}${u.hash}`;
  return VENDORS.find((v) => v.domains.includes(site) && v.hosts.test(host) && (anyPage || !v.path || v.path.test(at))) ?? null;
}

/** what the page shows about one text that looks like a key */
export interface Shown {
  /** the element's (or the field's) whole text */
  text: string;
  /** where it is: a field nobody can type in, a code element, other text */
  in: "readonly" | "code" | "text";
  /** a Copy button beside it */
  copy: boolean;
  /** text around it, for its expiry date */
  around: string;
}

export interface ApiKeyFound {
  vendor: string;
  key: string;
  /** AWS: the access key id */
  username?: string;
  /** YYYY-MM-DD */
  expires?: string;
}

/** "you won't be able to see it again" */
export const ONCE_RE =
  /(?:won['’]?t|will not|cannot|can['’]?t|not) be (?:able to (?:see|view|access|retrieve|copy)|(?:shown|displayed|visible|retrieved|available)) .{0,40}(?:again|once|after)|(?:only|just) (?:be )?(?:shown|displayed|visible|available|viewable|time)\b.{0,60}|(?:make sure (?:to|you)|be sure to|please) (?:copy|save|store)|copy (?:it|this|your|the) .{0,50}(?:now|somewhere|safe)|(?:save|store) (?:it|this|your|the) .{0,60}(?:safe|secure|somewhere)/i;

const oneTime = (s: Shown, page: string) => s.in === "readonly" || s.copy || (s.in === "code" && ONCE_RE.test(page));

/** The keys a vendor's page shows in full: whole texts in the vendor's format, set out to be copied. Masked ones never match. */
export function keysShown(vendor: ApiVendor, shown: Shown[], page: string, now = new Date()): ApiKeyFound[] {
  const out = new Map<string, ApiKeyFound>();
  const aws = vendor.id === "aws" ? shown.find((s) => AWS_ID.test(s.text.trim())) : undefined;
  if (vendor.id === "aws" && !aws) return [];
  for (const s of shown) {
    const key = s.text.trim();
    if (out.has(key) || !isKeyOf(vendor, key) || !oneTime(s, page)) continue;
    out.set(key, { vendor: vendor.id, key, ...(aws ? { username: aws.text.trim() } : {}), ...(expiryIn(s.around, now) ? { expires: expiryIn(s.around, now)! } : {}) });
  }
  // two texts that could be the secret: not clear which one is
  return aws && out.size > 1 ? [] : [...out.values()];
}

/** also what the background checks of what a page sends */
export function isKeyOf(vendor: ApiVendor, key: string): boolean {
  if (!vendor.key.test(key)) return false;
  // placeholders in examples ("sk_test_xxxxxxxx…"); an AWS secret mixes its characters
  if (/(.)\1{7}/.test(key)) return false;
  return vendor.id !== "aws" || (/[a-z]/.test(key) && /[A-Z]/.test(key) && /[0-9/+]/.test(key));
}

export const isAwsKeyId = (s: string): boolean => AWS_ID.test(s);

const MONTHS = ["jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec"];

/** The date after "expires" in the text, when there's exactly one and it's still to come. */
export function expiryIn(text: string, now = new Date()): string | null {
  const found = new Set<string>();
  const add = (y: number, m: number, d: number) => {
    const t = new Date(Date.UTC(y, m - 1, d));
    if (t.getUTCMonth() === m - 1 && t.getUTCDate() === d) found.add(t.toISOString().slice(0, 10));
  };
  for (const m of text.matchAll(/expir(?:es|y|ation|ing|e)?\b[^.;\n]{0,24}?[\s:]((?:(?:mon|tue|wed|thu|fri|sat|sun)[a-z]*,? )?(?:\d{4}-\d{2}-\d{2}|[a-z]{3,9}\.? \d{1,2},? \d{4}|\d{1,2} [a-z]{3,9}\.?,? \d{4}))/gi)) {
    const s = m[1].toLowerCase();
    const iso = /(\d{4})-(\d{2})-(\d{2})/.exec(s);
    if (iso) {
      add(Number(iso[1]), Number(iso[2]), Number(iso[3]));
      continue;
    }
    const w = /(?:([a-z]{3,9})\.? (\d{1,2}),?|(\d{1,2}) ([a-z]{3,9})\.?,?) (\d{4})$/.exec(s);
    const month = MONTHS.indexOf((w?.[1] ?? w?.[4] ?? "").slice(0, 3)) + 1;
    if (w && month) add(Number(w[5]), month, Number(w[2] ?? w[3]));
  }
  const [only, more] = [...found];
  return only && !more && only > now.toISOString().slice(0, 10) ? only : null;
}

/** "ghp_••••3f9c": enough to recognise it by */
export const maskKey = (key: string): string => `${/^[A-Za-z]{2,10}[-_](?:[a-z]{2,8}[-_])?/.exec(key)?.[0] ?? ""}••••${key.slice(-4)}`;

