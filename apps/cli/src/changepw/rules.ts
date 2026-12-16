/**
 * The deterministic part of the password changer, tried before any model: where a site's change-password page is
 * (/.well-known/change-password, a small registry of known sites), which fields of a form take the current, new and
 * confirmed password, which button submits it, what the page says afterwards (changed, refused, wrong current
 * password, needs a person), and what a refusal says about the passwords the site accepts. Pure functions over the
 * page outline (page.ts), so all of it is unit-tested.
 */
import { DEFAULT_GENERATOR, type GeneratorOptions } from "@openpassword/core";
import { registrableDomain } from "../mcp/signin/policy.ts";
import { DANGEROUS, type Constraints } from "./actions.ts";
import type { Outline, OutlineAction, OutlineControl } from "./page.ts";

// ───────────────────────────── where to start ─────────────────────────────

export interface KnownSite {
  /** registrable domains it is for */
  domains: string[];
  /** where its change-password form is (a page of the same site; the policy still checks it) */
  changeUrl: string;
}

/**
 * Sites whose change-password page is known. Only a hint: every page is still checked against the login's websites,
 * and found and filled like any other. Sites that send /.well-known/change-password to the right page need no entry.
 */
export const KNOWN_SITES: KnownSite[] = [
  { domains: ["github.com"], changeUrl: "https://github.com/settings/security" },
  { domains: ["gitlab.com"], changeUrl: "https://gitlab.com/-/user_settings/password/edit" },
  { domains: ["x.com", "twitter.com"], changeUrl: "https://x.com/settings/password" },
  { domains: ["dropbox.com"], changeUrl: "https://www.dropbox.com/account/security" },
  { domains: ["live.com", "microsoft.com", "outlook.com"], changeUrl: "https://account.live.com/password/Change" },
  { domains: ["google.com"], changeUrl: "https://myaccount.google.com/signinoptions/password" },
];

export function knownSite(url: string): KnownSite | null {
  let host: string;
  try {
    host = new URL(url).hostname;
  } catch {
    return null;
  }
  const domain = registrableDomain(host);
  return KNOWN_SITES.find((s) => s.domains.includes(domain)) ?? null;
}

/** The W3C "well-known URL for changing passwords" of a site. */
export const wellKnownUrl = (origin: string) => new URL("/.well-known/change-password", origin).href;

/** Pages to try first, in order: the one the person gave, the registry's, the site's well-known URL, its home page. */
export function startPages(websites: string[], given?: string): string[] {
  const out: string[] = [];
  const add = (u: string | null | undefined) => {
    if (u && !out.includes(u)) out.push(u);
  };
  add(given);
  for (const w of websites) {
    let origin: string;
    try {
      origin = new URL(w).origin;
    } catch {
      continue;
    }
    add(knownSite(w)?.changeUrl);
    add(wellKnownUrl(origin));
    add(new URL("/", origin).href);
  }
  return out;
}

// ───────────────────────────── the change form ─────────────────────────────

export type Role = "current" | "new" | "confirm";

const hintsOf = (c: OutlineControl) => `${c.label} ${c.name} ${c.htmlId} ${c.placeholder}`.toLowerCase();
const CONFIRM_RE = /confirm|again|repeat|re-?type|re-?enter|verif|bestätig|wiederhol|confirmer|confirmar|repetir|password_?2\b|passwordconfirmation|password_confirmation/;
const CURRENT_RE = /current|old|existing|present|actual|aktuell|bisher|actuel|ancien|atual|vigente|antig/;
const NEW_RE = /\bnew\b|new[-_ ]?pass|newpass|neues?|nouveau|nueva|nova\b|replacement|choose a password|create a password/;

/** What a password field is for, from its autocomplete and its label, name, id and placeholder; null if it doesn't say. */
export function roleOf(c: OutlineControl): Role | null {
  const ac = c.autocomplete.toLowerCase();
  const h = hintsOf(c);
  if (CONFIRM_RE.test(h)) return "confirm";
  if (ac.includes("current-password") || CURRENT_RE.test(h)) return "current";
  if (ac.includes("new-password") || NEW_RE.test(h)) return "new";
  return null;
}

const OTP_RE = /one[-_ ]?time|\botp\b|totp|2fa|mfa|two[-_ ]?factor|verification[-_ ]?code|security[-_ ]?code|auth(entication|enticator)?[-_ ]?code|passcode|^code$/;
export const isOtpField = (c: OutlineControl) =>
  c.tag === "input" && c.type !== "password" && (c.autocomplete.toLowerCase().includes("one-time-code") || OTP_RE.test(hintsOf(c).trim()));

export interface ChangeForm {
  current?: string;
  new: string;
  confirm?: string;
  otp?: string;
  /** the button that submits it; when there is none, the form is submitted with requestSubmit */
  submit?: string;
  /** the element id of the <form>, if there is one */
  form: string | null;
}

/**
 * The change-password form on the page: its fields by role and its submit button. "ambiguous" when there are password
 * fields for a new password but which is which isn't clear (a model can tell), null when there is no such form.
 */
export function changeForm(o: Outline): ChangeForm | "ambiguous" | null {
  const pw = o.controls.filter((c) => c.tag === "input" && c.type === "password");
  if (!pw.length) return null;
  // the group of password fields that asks for a new one
  const groups = new Map<string, OutlineControl[]>();
  for (const c of pw) groups.set(c.form ?? "", [...(groups.get(c.form ?? "") ?? []), c]);
  let chosen: OutlineControl[] | null = null;
  for (const g of groups.values()) {
    const roles = g.map(roleOf);
    const currentPlusOne = g.length === 2 && roles.includes("current") && roles.includes(null);
    if (roles.includes("new") || roles.includes("confirm") || g.length >= 3 || currentPlusOne) {
      chosen = g;
      break;
    }
  }
  if (!chosen) {
    // two unlabelled password fields: a change form (current + new, or new + confirm), but which one isn't clear
    for (const g of groups.values()) if (g.length === 2 && g.every((c) => roleOf(c) === null)) return "ambiguous";
    return null;
  }
  const roles = assignRoles(chosen.map(roleOf));
  if (!roles) return "ambiguous";
  const out: Partial<Record<Role, string>> = {};
  chosen.forEach((c, i) => (out[roles[i]] = c.id));
  if (!out.new) return "ambiguous";
  const form = chosen[0].form;
  const otp = o.controls.find((c) => isOtpField(c) && (c.form ?? "") === (form ?? ""));
  return { current: out.current, new: out.new, confirm: out.confirm, otp: otp?.id, submit: submitButton(o, form)?.id, form };
}

const ORDER: Role[] = ["current", "new", "confirm"];

/**
 * Roles for a form's password fields, in page order, from the roles their labels give (null = unlabelled). Forms put
 * them in the order current, new, confirm, so an unlabelled field takes a missing role between its neighbours';
 * when more than one fits and there are fewer fields than roles left, "new" first (current is optional). Null when
 * the fields can't be told apart.
 */
export function assignRoles(given: (Role | null)[]): Role[] | null {
  const used = new Set<Role>();
  const roles: (Role | null)[] = given.map((r) => {
    // two "new-password" fields: the second confirms
    const role: Role | null = r && !used.has(r) ? r : r === "new" && !used.has("confirm") ? "confirm" : null;
    if (role) used.add(role);
    return role;
  });
  for (let i = 0; i < roles.length; i++) {
    if (roles[i]) continue;
    const before = roles.slice(0, i).filter((r): r is Role => !!r).map((r) => ORDER.indexOf(r));
    const after = roles.slice(i + 1).filter((r): r is Role => !!r).map((r) => ORDER.indexOf(r));
    const lo = before.length ? Math.max(...before) : -1;
    const hi = after.length ? Math.min(...after) : ORDER.length;
    const fits = ORDER.filter((r, k) => k > lo && k < hi && !used.has(r));
    if (!fits.length) return null;
    const unlabelled = roles.slice(i).filter((r) => !r).length;
    const pick = unlabelled < fits.length && fits.includes("new") ? "new" : fits[0];
    roles[i] = pick;
    used.add(pick);
  }
  return roles as Role[];
}

const SUBMIT_TEXT =/change|update|save|set|submit|confirm|continue|reset|apply|ok\b|done|next|ändern|speichern|modifier|enregistrer|cambiar|guardar|alterar|salvar/i;
const NOT_SUBMIT = /cancel|back|forgot|show|hide|generate|toggle|eye|abbrechen|annuler|cancelar/i;

/** The button that submits a form (by its element id, or the buttons outside any form when it has none). */
export function submitButton(o: Outline, form: string | null): OutlineAction | null {
  const inForm = o.actions.filter((a) => a.kind === "button" && !a.disabled && (a.form ?? "") === (form ?? "") && !NOT_SUBMIT.test(a.text) && !DANGEROUS.test(a.text));
  return inForm.find((a) => a.submit && SUBMIT_TEXT.test(a.text)) ?? inForm.find((a) => a.submit) ?? inForm.find((a) => SUBMIT_TEXT.test(a.text)) ?? null;
}

// ───────────────────────────── finding the page ─────────────────────────────

const LINK_RANK: [RegExp, number][] = [
  [/change (your )?password|update (your )?password|passwort ändern|changer (le|de|votre) mot de passe|cambiar (la )?contraseña/i, 6],
  [/^password$|passwort|mot de passe|contraseña|senha/i, 5],
  [/sign[- ]?in (and|&) security|login (and|&) security|security|sicherheit|sécurité|seguridad|segurança/i, 4],
  [/account settings|settings|einstellungen|paramètres|configuración|configurações/i, 3],
  [/account|my account|konto|compte|cuenta|conta|profile|profil|perfil/i, 2],
];

/** Links and buttons on the page that probably lead to the change-password form, best first, with how likely. */
export function navigationCandidates(o: Outline): { action: OutlineAction; rank: number }[] {
  const scored: { action: OutlineAction; rank: number }[] = [];
  for (const a of o.actions) {
    if (a.disabled || DANGEROUS.test(a.text)) continue;
    const text = a.text.trim();
    let rank = 0;
    for (const [re, r] of LINK_RANK) if (re.test(text)) rank = Math.max(rank, r);
    // a link whose path says it (/settings/password) counts a little less than its text
    if (!rank && a.href) {
      try {
        const p = new URL(a.href).pathname.toLowerCase();
        if (/password/.test(p)) rank = 4;
        else if (/security/.test(p)) rank = 3;
        else if (/settings|account/.test(p)) rank = 1;
      } catch {
        /* not a URL */
      }
    }
    if (rank) scored.push({ action: a, rank });
  }
  return scored.sort((x, y) => y.rank - x.rank);
}

// ───────────────────────────── what the page says ─────────────────────────────

const SUCCESS_RE =
  /password (has been |was |is )?(successfully )?(changed|updated|reset|saved)|(changed|updated) your password|password change (was )?successful|successfully (changed|updated) (your )?password|new password (has been |was )?(saved|set)|passwort (wurde )?(erfolgreich )?geändert|mot de passe (a été )?(modifié|changé)|contraseña (ha sido )?(cambiada|actualizada)|senha (foi )?(alterada|atualizada)/i;
const CURRENT_WRONG_RE =
  /(current|old|existing) password (is |was )?(incorrect|wrong|invalid|not correct|doesn'?t match|does not match)|incorrect (current |old )?password|wrong (current |old )?password|password you entered is incorrect|(current|old) password.{0,20}(incorrect|wrong|invalid)/i;
const MISMATCH_RE = /passwords? (do not|don'?t|did not|didn'?t) match|confirmation (does not|doesn'?t) match|must match/i;
const POLICY_RE =
  /at least \d+|minimum (of )?\d+|\d+ or more|at most \d+|maximum (of )?\d+|no more than \d+|too (short|long|weak|common|simple|easy)|not (strong|secure|complex) enough|must (be|contain|include|have|not)|requirements?|complexity|not allowed|isn'?t allowed|invalid characters?|special characters?|(upper|lower) ?case|can'?t contain|cannot contain|(same as|reuse|used (before|recently|previously)|recent|previous) (\w+ )?passwords?|password.{0,40}(weak|insecure|common|compromised|breach)/i;

export type Verdict = { kind: "success" } | { kind: "current_wrong" | "mismatch"; text: string } | { kind: "policy"; text: string; constraints: Constraints } | { kind: "error"; text: string } | null;

/**
 * What the page says about a submitted change, or null when it says nothing the rules understand. Messages (alerts,
 * status lines, errors marked on fields) count before the rest of the page, and a success message before any hint
 * about password rules a page shows all the time: reading a success as a refusal would mean trying another password.
 */
export function verdict(o: Outline): Verdict {
  const errors = [...o.messages, ...o.controls.filter((c) => c.invalid && c.hint).map((c) => c.hint)];
  const rest = [...o.headings, ...o.texts];
  const first = (list: string[], re: RegExp) => list.find((t) => re.test(t));
  const wrong = first(o.messages, CURRENT_WRONG_RE);
  if (wrong) return { kind: "current_wrong", text: wrong };
  if (first(o.messages, SUCCESS_RE)) return { kind: "success" };
  const policy = first(errors, POLICY_RE) ?? (o.controls.some((c) => c.invalid) ? first(o.texts, POLICY_RE) : undefined);
  if (policy) return { kind: "policy", text: policy, constraints: constraintsFrom(policy) };
  const mismatch = first(errors, MISMATCH_RE);
  if (mismatch) return { kind: "mismatch", text: mismatch };
  const wrongElsewhere = first(rest, CURRENT_WRONG_RE);
  if (wrongElsewhere) return { kind: "current_wrong", text: wrongElsewhere };
  if (first(rest, SUCCESS_RE)) return { kind: "success" };
  const error = o.messages.find((t) => /error|invalid|failed|couldn'?t|could not|unable|incorrect|wrong|try again/i.test(t));
  if (error) return { kind: "error", text: error };
  return null;
}

/** What a refusal says the site wants. */
export function constraintsFrom(text: string): Constraints {
  const c: Constraints = {};
  const t = text.toLowerCase();
  const n = (re: RegExp) => {
    const m = re.exec(t);
    return m ? Number(m.find((x, i) => i > 0 && x && /^\d+$/.test(x))) : undefined;
  };
  const min = n(/at least (\d+)|minimum (?:of )?(\d+)|(\d+) or more characters|(\d+)\+ characters|min(?:imum)?\.? (?:length )?(\d+)|between (\d+) and \d+/);
  const max = n(/at most (\d+)|maximum (?:of )?(\d+)|no more than (\d+)|(\d+) (?:characters )?or (?:fewer|less)|up to (\d+)|between \d+ and (\d+)/);
  if (min && min >= 4 && min <= 128) c.minLength = min;
  if (max && max >= 4 && max <= 128) c.maxLength = max;
  if (/too short/.test(t) && !c.minLength) c.minLength = 0; // longer, by how much unknown
  if (/(symbol|special character|punctuation)s?.{0,30}(not allowed|aren'?t allowed|isn'?t allowed|invalid)|(can'?t|cannot|must not|may not) (contain|include|use) (any )?(symbol|special character)|only (letters|alphanumeric)|letters and (numbers|digits) only|\bno (symbols|special characters|punctuation)\b/.test(t)) c.symbols = false;
  else if (/(symbol|special character)/.test(t)) c.symbols = true;
  if (/(number|digit)/.test(t) && !/only (letters|numbers)/.test(t)) c.digits = true;
  return c;
}

/** The recipe for the next try after a refusal. Always random characters (the form most sites accept). */
export function nextRecipe(prev: GeneratorOptions, c: Constraints, attempt: number): GeneratorOptions {
  const base = { ...DEFAULT_GENERATOR, mode: "random" as const, digits: c.digits ?? true };
  if (c.minLength === undefined && c.maxLength === undefined && c.symbols === undefined && c.digits === undefined) {
    // a refusal that doesn't say why: change what most often matters, symbols, then length
    return attempt <= 2 ? { ...base, length: 20, symbols: false } : { ...base, length: 16, symbols: true };
  }
  let length = prev.mode === "random" ? prev.length : 20;
  if (c.minLength !== undefined) length = c.minLength === 0 ? length + 8 : Math.max(length, c.minLength + 2);
  if (c.maxLength !== undefined) length = Math.min(length, c.maxLength);
  const symbols = c.symbols ?? (prev.mode === "random" ? prev.symbols : true);
  return { ...base, length: Math.max(8, Math.min(length, 100)), symbols };
}

// ───────────────────────────── what only a person can do ─────────────────────────────

const HUMAN_TEXT: [RegExp, string][] = [
  [/i'?m not a robot|verify (that )?you('re| are) (a )?human|are you a robot|captcha|unusual (traffic|activity)|security check/i, "the site wants a CAPTCHA or another check that you're human"],
  [/security question|secret question|mother'?s maiden|first pet/i, "the site asks a security question"],
  [/check your (e-?mail|inbox)|we('ve)? (sent|emailed) (you )?(a|an|the) (code|link|e-?mail|message)|verify your e-?mail|confirmation (link|e-?mail)|click the link/i, "the site sent an email to confirm it's you"],
  [/approve (the |this )?(sign[- ]?in|request|login)|push notification|use your security key|insert your security key|touch your security key|use (your )?passkey|text message|sms code|we (sent|texted) (a )?code to/i, "the site asks for a second factor that only you have"],
];

/**
 * Whether the page needs a person: a CAPTCHA, a security question, an email confirmation, a second factor this
 * login can't answer. Only headings and messages count for the text checks (a settings page that mentions
 * "security keys" in passing doesn't).
 */
export function humanNeeded(o: Outline, o2: { hasOtp: boolean; ignoreCaptcha?: boolean }): string | null {
  if (o.captcha && !o2.ignoreCaptcha) return HUMAN_TEXT[0][1];
  const said = [...o.headings, ...o.messages, o.title];
  for (const [re, why] of HUMAN_TEXT) if (said.some((t) => re.test(t))) return why;
  if (!o2.hasOtp && o.controls.some(isOtpField) && !o.controls.some((c) => c.type === "password")) return "the site asks for a one-time code, and this login has none saved";
  return null;
}

/** A short fingerprint of what the page shows, to tell whether it changed after a click. */
export const signature = (o: Outline) =>
  JSON.stringify([o.url, o.headings, o.messages, o.controls.map((c) => `${c.id}:${c.filled}:${c.invalid}:${c.hint}`), o.actions.length]);
