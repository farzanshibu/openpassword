/** Login form detection and filling (values set through the native setter so frameworks notice). */

import { CAPTCHA_RE, NOT_OTP_RE, OTP_RE, SKIP_RE, USER_RE, isPin, notPassword, notUsername, signInStep, usernameIsSuggestion } from "../shared/signin.ts";

export type FieldKind = "username" | "password" | "new-password" | "otp";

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
  // pushed out of the page ("left: -9999px"); a field scrolled out of view can still be scrolled to
  if (r.right + scrollX <= 0 || r.bottom + scrollY < -1000) return false;
  const cs = getComputedStyle(el);
  if (cs.visibility === "hidden" || cs.display === "none" || Number(cs.opacity) <= 0.05) return false;
  // inside something see-through, or folded to nothing
  if (el.checkVisibility?.({ opacityProperty: true, visibilityProperty: true }) === false || el.closest("[inert]")) return false;
  for (let n = el.parentElement, i = 0; n && i < 12; n = n.parentElement, i++) {
    if (n.clientWidth >= 2 && n.clientHeight >= 2) continue;
    const p = getComputedStyle(n);
    if (p.display !== "contents" && p.display !== "inline" && /hidden|clip/.test(p.overflow)) return false;
  }
  return frameShown(el);
}

/** A page of the same site in a hidden frame (some keep a copy of the sign-in form there) isn't there for the person. */
function frameShown(el: HTMLElement): boolean {
  const win = el.ownerDocument.defaultView;
  if (!win || win === win.top) return true;
  if (win.innerWidth < 4 || win.innerHeight < 4) return false;
  try {
    // null when the page around it is another origin's: nothing to ask
    const frame = win.frameElement as HTMLElement | null;
    return !frame || isVisible(frame);
  } catch {
    return true;
  }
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
/** fields that were writable at some point (a site may lock them again when they lose the focus) */
const wasWritable = new WeakSet<HTMLInputElement>();

/**
 * Can something be typed here? Some sites keep sign-in fields read-only until they're focused, against autofill: an
 * empty read-only password field, and the text field before it, count too (unlock() makes them writable).
 */
export function writable(el: HTMLInputElement): boolean {
  if (el.disabled) return false;
  if (!el.readOnly) {
    if (el.type === "password") wasWritable.add(el);
    return true;
  }
  if (wasWritable.has(el)) return true;
  if (el.value) return false;
  if (el.type === "password" || /readonly/i.test(`${el.getAttribute("onfocus") ?? ""} ${el.getAttribute("onclick") ?? ""}`)) return true;
  return TEXTLIKE.has(el.type) && inputsIn(scopeOf(el)).some((i) => i.type === "password" && i.readOnly && !i.disabled && !i.value);
}

/** Gives a read-only field the focus, so its page makes it writable. False when it stays read-only. */
export async function unlock(el: HTMLInputElement): Promise<boolean> {
  if (!el.readOnly) return true;
  el.focus({ preventScroll: true });
  for (const nudge of [() => {}, () => el.dispatchEvent(new FocusEvent("focus")), () => el.click()]) {
    nudge();
    for (let i = 0; i < 3 && el.readOnly; i++) await new Promise((r) => setTimeout(r, 30));
    if (!el.readOnly) return true;
  }
  return false;
}

const texts = (el: HTMLInputElement): string[] => [el.name, el.id, el.placeholder, el.getAttribute("aria-label") ?? "", labelText(el).trim()].filter(Boolean);
const usable = (el: HTMLInputElement) => writable(el) && isVisible(el) && !ignored(el) && !CAPTCHA_RE.test(`${el.name} ${el.id} ${el.placeholder}`);

function looksLikeOtp(el: HTMLInputElement): boolean {
  if (ac(el).includes("one-time-code")) return true;
  const parts = [el.name, el.id, el.placeholder, el.getAttribute("aria-label"), labelText(el).trim()].filter((x): x is string => !!x);
  if (!parts.some((p) => OTP_RE.test(p)) || /user|e-?mail|phone/i.test(el.name + " " + el.id)) return false;
  const h = parts.join(" ");
  if (NOT_OTP_RE.test(h)) return false;
  const max = el.maxLength > 0 ? el.maxLength : 99;
  return max <= 10 || el.inputMode === "numeric" || el.type === "number" || el.type === "tel" || /code|kod|c[oó]d|コード|קוד|码|碼|번호/i.test(h);
}

const DIGIT_RE = /(?:digit|character|char|otp|code|token|box|ziffer|cifra|chiffre)[-_ ]?[[(]?\d{1,2}\b|\bdigit\b/i;
/** one box of a code entered digit by digit: takes one character, or is named and sized like it */
const digitBox = (i: HTMLInputElement) =>
  TEXTLIKE.has(i.type) && (i.maxLength === 1 || (i.maxLength !== 0 && [i.name, i.id, i.getAttribute("aria-label") ?? ""].some((x) => DIGIT_RE.test(x)) && i.getBoundingClientRect().width <= 90)) && usable(i);

/** the boxes of a one-time code entered digit by digit: 4 to 8 of them together */
function otpGroup(el: HTMLInputElement): HTMLInputElement[] | null {
  if (!digitBox(el)) return null;
  let n: HTMLElement | null = el.parentElement;
  for (let i = 0; n && i < 5; i++, n = n.parentElement) {
    const group = Array.from(n.querySelectorAll<HTMLInputElement>("input")).filter(digitBox);
    if (group.length >= 4) return group.length <= 8 ? group : null;
    if (n === el.form) break;
  }
  return null;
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
  const all = inputsIn(scope).filter((i) => i.type === "password" && usable(i) && !looksLikeOtp(i) && !notPassword(texts(i)));
  return all.filter((i) => !isPin(texts(i)) || pinSignsIn(i, all));
}

/** A PIN is what a bank's sign-in may ask for beside a user number; elsewhere (activating a card, a payment) it isn't a password. */
function pinSignsIn(pin: HTMLInputElement, passwords: HTMLInputElement[]): boolean {
  if (/\bpassword\b|current-password/.test(ac(pin))) return true;
  const inputs = inputsIn(scopeOf(pin));
  if (passwords.some((p) => p !== pin && inputs.includes(p) && !isPin(texts(p))) || inputs.some((i) => i !== pin && usable(i) && looksLikeOtp(i))) return false;
  return inputs.slice(0, inputs.indexOf(pin)).some(isUsernameCandidate) || stepOf(pin) === "yes";
}

function isUsernameCandidate(i: HTMLInputElement): boolean {
  return TEXTLIKE.has(i.type) && i.type !== "number" && (/\busername\b/.test(ac(i)) || (!SKIP_RE.test(`${i.name} ${i.id} ${ac(i)}`) && !notUsername(texts(i)))) && !looksLikeOtp(i) && usable(i);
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
  // (what a field is called first: whether it can be seen and what form it's in take much longer to find out)
  const all = inputsIn(scope).filter((i) => TEXTLIKE.has(i.type));
  const explicit = (i: HTMLInputElement) => /username|email|webauthn/.test(ac(i)) || i.type === "email";
  const fits = (i: HTMLInputElement) => isUsernameCandidate(i) && stepOf(i) !== "no";
  return all.find((i) => explicit(i) && fits(i)) ?? all.find((i) => USER_RE.test(hints(i)) && fits(i)) ?? null;
}

export function otpFields(scope: ParentNode = document): HTMLInputElement[] {
  const all = inputsIn(scope).filter((i) => usable(i) && looksLikeOtp(i));
  if (all.length) return all[0].maxLength === 1 ? (otpGroup(all[0]) ?? [all[0]]) : [all[0]];
  // unlabelled digit boxes
  const first = inputsIn(scope).find((i) => usable(i) && i.maxLength === 1 && TEXTLIKE.has(i.type) && otpGroup(i));
  return first ? otpGroup(first)! : [];
}

export function classify(el: Element | null): FieldKind | null {
  if (!(el instanceof HTMLInputElement) || !writable(el) || ignored(el)) return null;
  if (CAPTCHA_RE.test(`${el.name} ${el.id} ${el.placeholder}`)) return null;
  const type = el.type.toLowerCase();
  if (looksLikeOtp(el) || otpGroup(el)) return type === "password" || TEXTLIKE.has(type) ? "otp" : null;
  if (type === "password" && (notPassword(texts(el)) || (isPin(texts(el)) && !passwordFields(scopeOf(el)).includes(el)))) return null;
  if (type === "password") return ac(el).includes("new-password") ? "new-password" : "password";
  if (!TEXTLIKE.has(type) || type === "number") return null;
  if (/username|webauthn/.test(ac(el))) return "username";
  if (SKIP_RE.test(el.name + " " + el.id + " " + ac(el)) || notUsername(texts(el))) return null;
  const pws = passwordFields(scopeOf(el));
  if (pws.length) return pws.some((p) => usernameFor(p) === el) ? "username" : null;
  return (type === "email" || /email/.test(ac(el)) || USER_RE.test(hints(el))) && stepOf(el) !== "no" ? "username" : null;
}

/** a username field that isn't for signing in: an email field elsewhere, or a sign-up (the "Suggest emails and usernames" setting) */
export function isUsernameSuggestion(el: HTMLInputElement): boolean {
  const pws = passwordFields(scopeOf(el));
  return usernameIsSuggestion({ passwords: pws.length, newPassword: pws.some((p) => isNewPasswordField(p)), step: stepOf(el) });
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
