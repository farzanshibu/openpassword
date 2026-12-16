/**
 * The script that finds and fills a sign-in form. It runs inside the page, in an isolated world created for it: a
 * JavaScript realm of its own over the same DOM, so the page's scripts can't wrap the functions it calls (the value
 * setter, click()) or read its variables. They still get the input events a person typing would cause, no more.
 *
 * It is sent to the browser as source text: it must not use anything from outside the function. Field detection
 * follows the browser extension (apps/extension/src/content/fields.ts and submitFrom in content/index.ts); keep
 * them in step. It returns what it found and did, never a value.
 */

export type Step = "username" | "password" | "otp";

export interface PageRequest {
  op: "scan" | "fill" | "clear";
  /** fill: the origin the policy checked; nothing is filled in a document of another origin */
  origin?: string;
  step?: Step;
  username?: string;
  password?: string;
  otp?: string;
  /** fill: ms between filling and clicking, so frameworks see the input first */
  delay?: number;
}

export interface PageScan {
  origin: string;
  /** the document has been parsed */
  ready: boolean;
  /** what could be filled now: "password" (with the username when the form has it), "otp", or a lone "username" */
  steps: Step[];
  /** only fields for a new password: a sign-up or change-password form */
  signup: boolean;
  /** the field the last fill started from is still shown (the page hasn't moved on, nor drawn its form again) */
  anchored: boolean;
}

export interface PageFill {
  ok: boolean;
  reason?: "origin" | "no-fields";
  filled: Step[];
  submitted: "button" | "form" | "auto" | null;
}

export type PageResult = PageScan | PageFill | { cleared: number };

export async function pageScript(req: PageRequest): Promise<PageResult> {
  const USER_RE = /user|login|e-?mail|mail|account|ident|nick|member|uid|phone|signin|sign_in|logon|handle/i;
  const OTP_RE = /one[-_ ]?time|\botp\b|otp[-_]?code|totp|2fa|mfa|two[-_ ]?factor|verification[-_ ]?code|verify[-_ ]?code|security[-_ ]?code|auth(entication|enticator)?[-_ ]?code|passcode|sms[-_ ]?code|mfa[-_ ]?code|^code$|[-_]code$/i;
  const SKIP_RE = /search|query|\bq\b|coupon|promo|captcha|zip|postal|card|cvc|cvv|address|city|first[-_ ]?name|last[-_ ]?name/i;
  const TEXTLIKE = new Set(["text", "email", "tel", "", "number"]);
  /** where this world keeps the fields it put a secret in, to clear them if the sign-in goes nowhere */
  const STASH = "__openpasswordFilled";
  const ANCHOR = "__openpasswordAnchor";
  const store = globalThis as unknown as Record<string, HTMLInputElement[] | undefined>;

  const isVisible = (el: HTMLElement) => {
    if (!el.isConnected) return false;
    const r = el.getBoundingClientRect();
    if (r.width < 4 || r.height < 4) return false;
    const cs = getComputedStyle(el);
    return cs.visibility !== "hidden" && cs.display !== "none" && Number(cs.opacity) > 0.05;
  };
  const labelText = (el: HTMLInputElement) => {
    const parts: string[] = [];
    for (const l of Array.from(el.labels ?? [])) parts.push(l.textContent ?? "");
    const by = el.getAttribute("aria-labelledby");
    if (by) for (const id of by.split(/\s+/)) parts.push(document.getElementById(id)?.textContent ?? "");
    return parts.join(" ").slice(0, 200);
  };
  const hints = (el: HTMLInputElement) => [el.name, el.id, el.getAttribute("autocomplete"), el.placeholder, el.getAttribute("aria-label"), el.className, labelText(el)].filter(Boolean).join(" ");
  const ac = (el: HTMLInputElement) => (el.getAttribute("autocomplete") ?? "").toLowerCase();
  const usable = (el: HTMLInputElement) => !el.disabled && !el.readOnly && isVisible(el);
  const looksLikeOtp = (el: HTMLInputElement) => {
    if (ac(el).includes("one-time-code")) return true;
    const parts = [el.name, el.id, el.placeholder, el.getAttribute("aria-label"), labelText(el).trim()].filter((x): x is string => !!x);
    if (!parts.some((p) => OTP_RE.test(p)) || /user|e-?mail|phone/i.test(el.name + " " + el.id)) return false;
    const max = el.maxLength > 0 ? el.maxLength : 99;
    return max <= 10 || el.inputMode === "numeric" || el.type === "number" || el.type === "tel" || /code/i.test(parts.join(" "));
  };
  const inputsIn = (scope: ParentNode) => Array.from(scope.querySelectorAll<HTMLInputElement>("input"));
  const otpGroup = (el: HTMLInputElement) => {
    if (el.maxLength !== 1) return null;
    const parent = el.parentElement?.parentElement ?? el.parentElement;
    if (!parent) return null;
    const group = inputsIn(parent).filter((i) => i.maxLength === 1 && TEXTLIKE.has(i.type) && usable(i));
    return group.length >= 4 && group.length <= 8 ? group : null;
  };
  const scopeOf = (el: HTMLInputElement): ParentNode => {
    if (el.form) return el.form;
    let n: HTMLElement | null = el.parentElement;
    for (let i = 0; n && i < 6; i++, n = n.parentElement) if (n.querySelectorAll("input").length > 1) return n;
    return el.getRootNode() as ParentNode;
  };
  const passwordFields = (scope: ParentNode = document) => inputsIn(scope).filter((i) => i.type === "password" && usable(i) && !looksLikeOtp(i));
  const isNewPassword = (el: HTMLInputElement) => {
    if (ac(el).includes("new-password")) return true;
    if (ac(el).includes("current-password")) return false;
    return passwordFields(scopeOf(el)).length >= 2;
  };
  const isUsernameCandidate = (i: HTMLInputElement) =>
    TEXTLIKE.has(i.type) && i.type !== "number" && usable(i) && !looksLikeOtp(i) && !SKIP_RE.test(i.name + " " + i.id + " " + (i.getAttribute("autocomplete") ?? ""));
  const usernameFor = (pw: HTMLInputElement) => {
    const all = inputsIn(scopeOf(pw));
    const before = all.slice(0, all.indexOf(pw)).filter(isUsernameCandidate);
    if (!before.length) return null;
    const explicit = before.filter((i) => /username|email|webauthn/.test(ac(i)) || i.type === "email");
    if (explicit.length) return explicit[explicit.length - 1];
    const hinted = before.filter((i) => USER_RE.test(hints(i)));
    return hinted.length ? hinted[hinted.length - 1] : before[before.length - 1];
  };
  const standaloneUsername = () => {
    const cands = inputsIn(document).filter(isUsernameCandidate);
    return cands.find((i) => /username|email|webauthn/.test(ac(i)) || i.type === "email") ?? cands.find((i) => USER_RE.test(hints(i))) ?? null;
  };
  const otpFields = (scope: ParentNode = document) => {
    const all = inputsIn(scope).filter((i) => usable(i) && looksLikeOtp(i));
    if (all.length) return all[0].maxLength === 1 ? (otpGroup(all[0]) ?? [all[0]]) : [all[0]];
    const first = inputsIn(scope).find((i) => usable(i) && i.maxLength === 1 && TEXTLIKE.has(i.type) && otpGroup(i));
    return first ? otpGroup(first)! : [];
  };
  /** a password field of a sign-in form: not one for a new password, nor in a form that also asks for one (change password) */
  const loginPassword = () => passwordFields().find((p) => !isNewPassword(p) && !passwordFields(scopeOf(p)).some(isNewPassword)) ?? null;

  const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value")!.set!;
  const setValue = (el: HTMLInputElement, value: string) => {
    el.focus({ preventScroll: true });
    el.dispatchEvent(new KeyboardEvent("keydown", { bubbles: true, composed: true, key: "Unidentified" }));
    setter.call(el, value);
    el.dispatchEvent(new InputEvent("input", { bubbles: true, composed: true, inputType: "insertReplacementText", data: value }));
    el.dispatchEvent(new KeyboardEvent("keyup", { bubbles: true, composed: true, key: "Unidentified" }));
    el.dispatchEvent(new Event("change", { bubbles: true }));
  };
  const fillOtp = (fields: HTMLInputElement[], code: string) => {
    if (fields.length > 1) {
      const digits = code.replace(/\s/g, "").split("");
      fields.slice(0, digits.length).forEach((f, i) => setValue(f, digits[i]));
      return fields;
    }
    setValue(fields[0], code);
    return fields.slice(0, 1);
  };
  /** the page's own sign-in button, clicked as a person would (frameworks that listen for clicks keep working) */
  const submitFrom = (anchor: HTMLInputElement): PageFill["submitted"] => {
    const scope: ParentNode = anchor.form ?? anchor.closest("form") ?? document;
    const label = (b: HTMLElement) => ((b as HTMLInputElement).value || b.textContent || b.getAttribute("aria-label") || "").trim().toLowerCase();
    const other = /\bwith\b|passkey|google|apple|facebook|microsoft|github|sso|forgot|create|sign ?up|register|cancel|back/;
    const buttons = Array.from(scope.querySelectorAll<HTMLElement>('button, input[type="submit"], [role="button"]')).filter(
      (b) => isVisible(b) && !(b as HTMLButtonElement).disabled && !other.test(label(b)),
    );
    const pick =
      buttons.find((b) => (b as HTMLButtonElement).type === "submit" && /sign|log|continue|next|submit|verify/.test(label(b))) ??
      buttons.find((b) => /^(sign ?in|log ?in|continue|next|verify)\b/.test(label(b))) ??
      buttons.find((b) => (b as HTMLButtonElement).type === "submit");
    if (pick) {
      pick.click();
      return "button";
    }
    if (anchor.form) {
      anchor.form.requestSubmit();
      return "form";
    }
    return null;
  };

  if (req.op === "clear") {
    let cleared = 0;
    for (const el of store[STASH] ?? []) {
      if (el.isConnected && el.value) {
        setValue(el, "");
        cleared++;
      }
    }
    store[STASH] = [];
    store[ANCHOR] = [];
    return { cleared };
  }

  if (req.op === "scan") {
    const pws = passwordFields();
    const login = loginPassword();
    const steps: Step[] = [];
    if (login) steps.push("password");
    if (otpFields().length) steps.push("otp");
    if (!steps.length && !pws.length && standaloneUsername()) steps.push("username");
    const anchored = (store[ANCHOR] ?? []).some(isVisible);
    return { origin: location.origin, ready: document.readyState !== "loading", steps, signup: pws.length > 0 && !login, anchored };
  }

  // fill: only into the document the policy approved
  if (location.origin !== req.origin) return { ok: false, reason: "origin", filled: [], submitted: null };
  const filled: Step[] = [];
  const secret: HTMLInputElement[] = [];
  let anchor: HTMLInputElement | null = null;
  if (req.step === "password") {
    const pw = loginPassword();
    if (pw && req.password) {
      const user = usernameFor(pw);
      if (user && req.username) {
        setValue(user, req.username);
        filled.push("username");
      }
      setValue(pw, req.password);
      filled.push("password");
      secret.push(pw);
      anchor = pw;
      const otp = req.otp ? otpFields(scopeOf(pw)) : [];
      if (otp.length && req.otp) {
        secret.push(...fillOtp(otp, req.otp));
        filled.push("otp");
      }
    }
  } else if (req.step === "otp") {
    const otp = otpFields();
    if (otp.length && req.otp) {
      secret.push(...fillOtp(otp, req.otp));
      filled.push("otp");
      anchor = otp[0];
    }
  } else if (req.step === "username") {
    const user = passwordFields().length ? null : standaloneUsername();
    if (user && req.username) {
      setValue(user, req.username);
      filled.push("username");
      anchor = user;
    }
  }
  if (!anchor) return { ok: false, reason: "no-fields", filled, submitted: null };
  store[STASH] = [...(store[STASH] ?? []), ...secret];
  store[ANCHOR] = [anchor];
  await new Promise((r) => setTimeout(r, req.delay ?? 200));
  // a code form that submitted itself once complete, or a page that already moved on
  if (!anchor.isConnected || !isVisible(anchor)) return { ok: true, filled, submitted: "auto" };
  return { ok: true, filled, submitted: submitFrom(anchor) };
}

/** The script as the browser receives it. */
export const PAGE_SCRIPT = pageScript.toString();
