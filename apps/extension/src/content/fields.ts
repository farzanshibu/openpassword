/** Login form detection and filling (values set through the native setter so frameworks notice). */

import { CAPTCHA_RE, NOT_OTP_RE, signInStep } from "../shared/signin.ts";

export type FieldKind = "username" | "password" | "new-password" | "otp";

const USER_RE = /user|login|e-?mail|mail|account|ident|nick|member|uid|phone|signin|sign_in|logon|handle/i;
const OTP_RE = /one[-_ ]?time|\botp\b|otp[-_]?code|totp|2fa|mfa|two[-_ ]?factor|verification[-_ ]?code|verify[-_ ]?code|security[-_ ]?code|auth(entication|enticator)?[-_ ]?code|passcode|sms[-_ ]?code|mfa[-_ ]?code|^code$|[-_]code$/i;
const SKIP_RE = /search|query|newsletter|subscri|client[-_ ]?(?:id|secret)|\bq\b|coupon|promo|captcha|zip|postal|card|cvc|cvv|address|city|first[-_ ]?name|last[-_ ]?name/i;
const TEXTLIKE = new Set(["text", "email", "tel", "", "number"]);

const IGNORE = "[data-1p-ignore], [data-op-ignore], [data-opw-ignore]";
/** the site asks password managers to leave this field (or everything around it) alone */
export function ignored(el: Element): boolean {
  for (let n: Element | null = el; n; ) {
    const hit: Element | null = n.closest(IGNORE);
    if (hit) return ["data-1p-ignore", "data-op-ignore", "data-opw-ignore"].some((a) => hit.hasAttribute(a) && hit.getAttribute(a) !== "false");
    const r: Node = n.getRootNode();
    n = r instanceof ShadowRoot ? r.host : null;
  }
  return false;
}

export function isVisible(el: HTMLElement): boolean {
  if (!el.isConnected) return false;
  const r = el.getBoundingClientRect();
  if (r.width < 4 || r.height < 4) return false;
  const cs = getComputedStyle(el);
  return cs.visibility !== "hidden" && cs.display !== "none" && Number(cs.opacity) > 0.05;
}

function labelText(el: HTMLInputElement): string {
  const parts: string[] = [];
  for (const l of Array.from(el.labels ?? [])) parts.push(l.textContent ?? "");
  const by = el.getAttribute("aria-labelledby");
  if (by) for (const id of by.split(/\s+/)) parts.push(document.getElementById(id)?.textContent ?? "");
  return parts.join(" ").slice(0, 200);
}

function hints(el: HTMLInputElement): string {
  return [el.name, el.id, el.getAttribute("autocomplete"), el.placeholder, el.getAttribute("aria-label"), el.className, labelText(el)].filter(Boolean).join(" ");
}

const ac = (el: HTMLInputElement) => (el.getAttribute("autocomplete") ?? "").toLowerCase();
const usable = (el: HTMLInputElement) => !el.disabled && !el.readOnly && isVisible(el) && !ignored(el) && !CAPTCHA_RE.test(`${el.name} ${el.id} ${el.placeholder}`);

function looksLikeOtp(el: HTMLInputElement): boolean {
  if (ac(el).includes("one-time-code")) return true;
  const parts = [el.name, el.id, el.placeholder, el.getAttribute("aria-label"), labelText(el).trim()].filter((x): x is string => !!x);
  if (!parts.some((p) => OTP_RE.test(p)) || /user|e-?mail|phone/i.test(el.name + " " + el.id)) return false;
  const h = parts.join(" ");
  if (NOT_OTP_RE.test(h)) return false;
  const max = el.maxLength > 0 ? el.maxLength : 99;
  return max <= 10 || el.inputMode === "numeric" || el.type === "number" || el.type === "tel" || /code/i.test(h);
}

/** single-digit OTP boxes (≥ 4 adjacent inputs with maxlength 1) */
function otpGroup(el: HTMLInputElement): HTMLInputElement[] | null {
  if (el.maxLength !== 1) return null;
  const parent = el.parentElement?.parentElement ?? el.parentElement;
  if (!parent) return null;
  const group = Array.from(parent.querySelectorAll<HTMLInputElement>("input")).filter((i) => i.maxLength === 1 && TEXTLIKE.has(i.type) && usable(i));
  return group.length >= 4 && group.length <= 8 ? group : null;
}

function scopeOf(el: HTMLElement): ParentNode {
  if (el instanceof HTMLInputElement && el.form) return el.form;
  // formless pages: the closest ancestor that also holds other inputs
  let n: HTMLElement | null = el.parentElement;
  for (let i = 0; n && i < 6; i++, n = n.parentElement) if (n.querySelectorAll("input").length > 1) return n;
  return el.getRootNode() as ParentNode;
}

const inputsIn = (scope: ParentNode) => Array.from(scope.querySelectorAll<HTMLInputElement>("input"));

export function passwordFields(scope: ParentNode = document): HTMLInputElement[] {
  return inputsIn(scope).filter((i) => i.type === "password" && usable(i) && !looksLikeOtp(i));
}

function isUsernameCandidate(i: HTMLInputElement): boolean {
  return TEXTLIKE.has(i.type) && i.type !== "number" && usable(i) && !looksLikeOtp(i) && !SKIP_RE.test(i.name + " " + i.id + " " + (i.getAttribute("autocomplete") ?? ""));
}

/** The username/email field that belongs to a password field (the closest one before it). */
export function usernameFor(pw: HTMLInputElement): HTMLInputElement | null {
  const all = inputsIn(scopeOf(pw));
  const before = all.slice(0, all.indexOf(pw)).filter(isUsernameCandidate);
  if (!before.length) return null;
  const explicit = before.filter((i) => /username|email|webauthn/.test(ac(i)) || i.type === "email");
  if (explicit.length) return explicit[explicit.length - 1];
  const hinted = before.filter((i) => USER_RE.test(hints(i)));
  return hinted.length ? hinted[hinted.length - 1] : before[before.length - 1];
}

/** the form around a lone email field: a sign-in's first step, or a newsletter, a checkout…? */
export function stepOf(el: HTMLInputElement): "yes" | "maybe" | "no" {
  const scope = scopeOf(el);
  const form = scope instanceof Element ? scope : null;
  const attrs = (n: Element | null) => (n ? ["id", "class", "name", "action", "aria-label"].map((a) => n.getAttribute(a) ?? "").join(" ") : "");
  const buttons = form ? Array.from(form.querySelectorAll<HTMLElement>('button, input[type="submit"], [role="button"]')).slice(0, 12) : [];
  return signInStep({
    autocomplete: ac(el),
    form: `${attrs(form)} ${attrs(form?.parentElement ?? null)} ${hints(el)}`.slice(0, 1500),
    buttons: buttons.map((b) => (b as HTMLInputElement).value || b.textContent || b.getAttribute("aria-label") || "").join(" ").slice(0, 600),
    path: location.pathname,
  });
}

/** A username step without a password field (e.g. "Enter your email" first). */
export function standaloneUsername(scope: ParentNode = document): HTMLInputElement | null {
  const cands = inputsIn(scope).filter((i) => isUsernameCandidate(i) && stepOf(i) !== "no");
  return cands.find((i) => /username|email|webauthn/.test(ac(i)) || i.type === "email") ?? cands.find((i) => USER_RE.test(hints(i))) ?? null;
}

export function otpFields(scope: ParentNode = document): HTMLInputElement[] {
  const all = inputsIn(scope).filter((i) => usable(i) && looksLikeOtp(i));
  if (all.length) return all[0].maxLength === 1 ? (otpGroup(all[0]) ?? [all[0]]) : [all[0]];
  // unlabelled digit boxes
  const first = inputsIn(scope).find((i) => usable(i) && i.maxLength === 1 && TEXTLIKE.has(i.type) && otpGroup(i));
  return first ? otpGroup(first)! : [];
}

export function classify(el: Element | null): FieldKind | null {
  if (!(el instanceof HTMLInputElement) || el.disabled || el.readOnly || ignored(el)) return null;
  if (CAPTCHA_RE.test(`${el.name} ${el.id} ${el.placeholder}`)) return null;
  const type = el.type.toLowerCase();
  if (looksLikeOtp(el) || otpGroup(el)) return type === "password" || TEXTLIKE.has(type) ? "otp" : null;
  if (type === "password") return ac(el).includes("new-password") ? "new-password" : "password";
  if (!TEXTLIKE.has(type) || type === "number") return null;
  if (/username|email|webauthn/.test(ac(el))) return "username";
  if (SKIP_RE.test(el.name + " " + el.id + " " + ac(el))) return null;
  const pws = passwordFields(scopeOf(el));
  if (pws.length) return pws.some((p) => usernameFor(p) === el) ? "username" : null;
  return (type === "email" || USER_RE.test(hints(el))) && stepOf(el) !== "no" ? "username" : null;
}

/** new-password field, or a password field in a form with several (sign-up / change password) */
export function isNewPasswordField(el: HTMLInputElement): boolean {
  if (ac(el).includes("new-password")) return true;
  if (ac(el).includes("current-password")) return false;
  return passwordFields(scopeOf(el)).length >= 2;
}

// ───────────────────────────── filling ─────────────────────────────

const nativeValueSetter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value")!.set!;
const nativeTextAreaSetter = Object.getOwnPropertyDescriptor(HTMLTextAreaElement.prototype, "value")!.set!;

export function setValue(el: HTMLInputElement | HTMLTextAreaElement, value: string) {
  el.focus({ preventScroll: true });
  el.dispatchEvent(new KeyboardEvent("keydown", { bubbles: true, composed: true, key: "Unidentified" }));
  (el instanceof HTMLTextAreaElement ? nativeTextAreaSetter : nativeValueSetter).call(el, value);
  el.dispatchEvent(new InputEvent("input", { bubbles: true, composed: true, inputType: "insertReplacementText", data: value }));
  el.dispatchEvent(new KeyboardEvent("keyup", { bubbles: true, composed: true, key: "Unidentified" }));
  el.dispatchEvent(new Event("change", { bubbles: true }));
}

export function fillOtp(fields: HTMLInputElement[], code: string): HTMLInputElement[] {
  if (fields.length > 1) {
    const digits = code.replace(/\s/g, "").split("");
    fields.slice(0, digits.length).forEach((f, i) => setValue(f, digits[i]));
    return fields;
  }
  if (fields[0]) setValue(fields[0], code);
  return fields.slice(0, 1);
}

export interface LoginTarget {
  username: HTMLInputElement | null;
  password: HTMLInputElement | null;
  otp: HTMLInputElement[];
}

/** Fields to fill, around the focused field if there is one, otherwise the first login form. */
export function findTarget(anchor: HTMLInputElement | null): LoginTarget {
  const kind = classify(anchor);
  if (anchor && kind === "otp") return { username: null, password: null, otp: otpGroup(anchor) ?? [anchor] };
  const scope: ParentNode = anchor && kind ? scopeOf(anchor) : (passwordFields()[0] ? scopeOf(passwordFields()[0]) : document);
  const pws = passwordFields(scope);
  const current = pws.filter((p) => !ac(p).includes("new-password"));
  let password: HTMLInputElement | null = anchor && (kind === "password" || kind === "new-password") ? anchor : (current[0] ?? pws[0] ?? null);
  if (password && kind === "new-password" && current.length) password = current[0];
  const username = password ? usernameFor(password) : kind === "username" ? anchor : standaloneUsername(scope);
  return { username, password, otp: otpFields(scope) };
}
