/**
 * What a website accepts as a password, in the `passwordrules` language Apple's "Customizing Password AutoFill Rules"
 * describes (`required: upper; required: digit; allowed: [-_.]; maxlength: 16`), and passwords that satisfy it.
 * The rules come from the field's `passwordrules` attribute or from Apple's list of sites' quirks.
 *
 * Classes in one property are a union; every `required` property needs one of its characters; with no `allowed`
 * the required characters are the allowed ones; with neither, all printable ASCII is. The iOS extension reads them the same way
 * (apps/mobile/targets/autofill/OpwShared.swift). Characters are picked with randomInt (rejection sampling, so no modulo bias).
 */
import { randomInt } from "./crypto.ts";
import { DEFAULT_GENERATOR, generatePassword } from "./generator.ts";
import type { GeneratorOptions } from "./types.ts";

export interface PasswordRules {
  /** each needs at least one of its characters */
  required: string[];
  /** characters allowed besides the required ones */
  allowed: string;
  /** the same character at most this many times in a row */
  maxConsecutive?: number;
  minLength?: number;
  maxLength?: number;
}

const ASCII = Array.from({ length: 0x7f - 0x20 }, (_, i) => String.fromCharCode(0x20 + i)).join("");
const CLASSES: Record<string, string> = {
  upper: "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
  lower: "abcdefghijklmnopqrstuvwxyz",
  digit: "0123456789",
  special: "-~!@#$%^&*_+=`|(){}[:;\"'<>,.? ]",
  "ascii-printable": ASCII,
  // a password outside ASCII is asking for trouble with keyboards and other apps
  unicode: ASCII,
};
CLASSES.digits = CLASSES.digit;

/** what OpenPassword's own generator uses: letters without the ones easily mistaken, and symbols most sites take */
const LOWER = "abcdefghijkmnopqrstuvwxyz";
const UPPER = "ABCDEFGHJKLMNPQRSTUVWXYZ";
const SYMBOLS = "!@#$%^&*.-_=+?";

const union = (...sets: string[]) => [...new Set(sets.join(""))].sort().join("");
const common = (a: string, b: string) => [...a].filter((c) => b.includes(c)).join("");

/** Splits on `sep` outside custom classes ("[…]"; a "]" right after the "[" belongs to the class). */
function split(s: string, sep: string): string[] {
  const out: string[] = [];
  let cur = "";
  let start = -1;
  for (let i = 0; i < s.length; i++) {
    const c = s[i];
    if (start >= 0) {
      if (c === "]" && i > start + 1) start = -1;
    } else if (c === "[") start = i;
    else if (c === sep) {
      out.push(cur);
      cur = "";
      continue;
    }
    cur += c;
  }
  if (cur.trim()) out.push(cur);
  return out;
}

/** "upper, digit, [-_.]" → all of those characters; names it doesn't know are ignored */
function classes(value: string): string {
  return union(
    ...split(value, ",").map((part) => {
      const p = part.trim();
      if (p.length >= 2 && p.startsWith("[") && p.endsWith("]")) return common(p.slice(1, -1), ASCII);
      const name = p.toLowerCase();
      return Object.hasOwn(CLASSES, name) ? CLASSES[name] : "";
    }),
  );
}

/** Null when there's no rule in it that this parser understands (then the usual recipe applies). */
export function parsePasswordRules(text: string | null | undefined): PasswordRules | null {
  if (!text || text.length > 2000) return null;
  const r: PasswordRules = { required: [], allowed: "" };
  let understood = false;
  for (const rule of split(text, ";")) {
    const colon = rule.indexOf(":");
    if (colon < 0) continue;
    const name = rule.slice(0, colon).trim().toLowerCase();
    const value = rule.slice(colon + 1).trim();
    const n = /^\d{1,6}$/.test(value) ? Number(value) : NaN;
    if (name === "required" || name === "allowed") {
      const set = classes(value);
      if (!set) continue;
      if (name === "allowed") r.allowed = union(r.allowed, set);
      else if (!r.required.includes(set)) r.required.push(set);
    } else if (name === "max-consecutive" && n > 0) r.maxConsecutive = Math.min(r.maxConsecutive ?? n, n);
    else if (name === "minlength" && n >= 0) r.minLength = Math.max(r.minLength ?? n, n);
    else if (name === "maxlength" && n > 0) r.maxLength = Math.min(r.maxLength ?? n, n);
    else continue;
    understood = true;
  }
  return understood ? r : null;
}

/** Below this a field's maxlength isn't about a password (a PIN box, one box per character). */
const SHORTEST_MAX = 6;

/**
 * The rules with a field's own minlength / maxlength (-1 or 0: none). Where a site contradicts itself, its rules win.
 * Null when there's nothing to follow.
 */
export function withFieldLengths(rules: PasswordRules | null, field: { minLength?: number; maxLength?: number }): PasswordRules | null {
  const min = field.minLength && field.minLength > 0 ? field.minLength : 0;
  const max = field.maxLength && field.maxLength >= SHORTEST_MAX ? field.maxLength : 0;
  if (!min && !max) return rules;
  const r: PasswordRules = { ...(rules ?? { required: [], allowed: "" }) };
  if (max && max >= (r.minLength ?? 0)) r.maxLength = Math.min(r.maxLength ?? max, max);
  if (min && min <= (r.maxLength ?? min)) r.minLength = Math.max(r.minLength ?? min, min);
  return r;
}

/** Every character a password for these rules may contain. */
export const allowedCharacters = (r: PasswordRules): string => (r.allowed || r.required.length ? union(r.allowed, ...r.required) : ASCII);

function longestRun(chars: ArrayLike<string>): number {
  let best = 0;
  let run = 0;
  for (let i = 0; i < chars.length; i++) {
    run = i && chars[i] === chars[i - 1] ? run + 1 : 1;
    best = Math.max(best, run);
  }
  return best;
}

export function satisfiesRules(password: string, r: PasswordRules): boolean {
  const ok = allowedCharacters(r);
  return (
    password.length >= (r.minLength ?? 0) &&
    password.length <= (r.maxLength ?? Infinity) &&
    [...password].every((c) => ok.includes(c)) &&
    r.required.every((set) => [...password].some((c) => set.includes(c))) &&
    longestRun(password) <= (r.maxConsecutive ?? Infinity)
  );
}

/** Lengths worth choosing: at least 8, like the generator's own (or the site's minimum) unless the site's maximum is lower. */
export function lengthsForRules(r: PasswordRules | null): { min: number; max: number } {
  const max = Math.min(r?.maxLength ?? 64, 100);
  return { min: Math.min(max, Math.max(r?.minLength ?? 0, 8)), max: Math.max(max, Math.min(r?.minLength ?? 0, 100)) };
}

const pick = (s: string) => s[randomInt(s.length)];

/**
 * A password the rules accept, as close to the person's recipe as they allow: words or a PIN only where those happen
 * to fit, otherwise random characters, with digits or symbols the recipe leaves out only when the site insists.
 * Null when nothing can satisfy the rules.
 */
export function generateForRules(rules: PasswordRules, o: GeneratorOptions = DEFAULT_GENERATOR): string | null {
  if (o.mode !== "random") {
    for (let i = 0; i < 50; i++) {
      const pw = generatePassword(o);
      if (satisfiesRules(pw, rules)) return pw;
    }
  }
  const recipe = o.mode === "random" ? o : DEFAULT_GENERATOR;
  const allowed = allowedCharacters(rules);
  const groups = [LOWER, UPPER, ...(recipe.digits ? [CLASSES.digit] : []), ...(recipe.symbols ? [SYMBOLS] : [])].map((g) => common(g, allowed)).filter(Boolean);
  let pool = groups.join("");
  // unusual rules (say digits and "*" only): whatever they allow, except a space
  if (pool.length < 10) pool = allowed.replace(" ", "") || allowed;
  const needed = rules.required.length ? rules.required.map((set) => common(set, pool) || common(set, LOWER + UPPER + CLASSES.digit + SYMBOLS) || set.replace(" ", "") || set) : groups;
  const { min, max } = lengthsForRules(rules);
  const length = Math.max(Math.min(Math.max(recipe.length, min), max), Math.min(needed.length, max));
  for (let attempt = 0; attempt < 2000; attempt++) {
    const chars = needed.slice(0, length).map(pick);
    while (chars.length < length) chars.push(pick(pool));
    for (let i = chars.length - 1; i > 0; i--) {
      const j = randomInt(i + 1);
      [chars[i], chars[j]] = [chars[j], chars[i]];
    }
    // starts with a letter where it can: friendlier to type and to forms
    const letter = chars.findIndex((c) => /[A-Za-z]/.test(c));
    if (letter > 0) [chars[0], chars[letter]] = [chars[letter], chars[0]];
    const pw = chars.join("");
    if (satisfiesRules(pw, rules)) return pw;
  }
  return null;
}
