/**
 * The only things a model can ask for, and the checks every answer goes through before anything happens: the right
 * shape, an element that is on the page now, of the right kind, on the same site, and a step that makes sense at
 * this point. A model never names a value: it names a placeholder (NEW_PASSWORD…) that is filled in here.
 */
import type { ModelView } from "./outline.ts";
import type { Placeholder } from "./page.ts";

export const PLACEHOLDERS: readonly Placeholder[] = ["USERNAME", "CURRENT_PASSWORD", "NEW_PASSWORD", "CONFIRM_NEW_PASSWORD", "OTP"];

/** What the site said about the passwords it accepts, as far as a model or the rules could read it. */
export interface Constraints {
  minLength?: number;
  maxLength?: number;
  symbols?: boolean;
  digits?: boolean;
}

export type Action =
  | { action: "navigate"; id: string }
  | { action: "click"; id: string }
  | { action: "fill"; id: string; value: Placeholder }
  | { action: "new_password_rejected"; reason: string; constraints: Constraints }
  | { action: "done"; result: "success" | "failure"; reason: string }
  | { action: "need_human"; reason: string };

export class InvalidAnswer extends Error {}

const ID = /^e\d{1,6}$/;
const reasonOf = (v: unknown) => (typeof v === "string" ? v.replace(/[\u0000-\u001f\u007f]/g, " ").trim().slice(0, 300) : "");

/** The first JSON object in a model's answer (models wrap it in prose or a code fence now and then). */
export function extractJson(text: string): unknown {
  const t = text.trim().replace(/^```(?:json)?\s*/i, "").replace(/\s*```$/, "");
  try {
    return JSON.parse(t);
  } catch {
    /* look for an object inside */
  }
  const start = t.indexOf("{");
  if (start === -1) throw new InvalidAnswer("the answer has no JSON object");
  let depth = 0;
  let inString = false;
  for (let i = start; i < t.length; i++) {
    const c = t[i];
    if (inString) {
      if (c === "\\") i++;
      else if (c === '"') inString = false;
    } else if (c === '"') inString = true;
    else if (c === "{") depth++;
    else if (c === "}" && --depth === 0) {
      try {
        return JSON.parse(t.slice(start, i + 1));
      } catch {
        break;
      }
    }
  }
  throw new InvalidAnswer("the answer isn't valid JSON");
}

const isObject = (v: unknown): v is Record<string, unknown> => !!v && typeof v === "object" && !Array.isArray(v);
const KEYS: Record<Action["action"], string[]> = {
  navigate: ["id"],
  click: ["id"],
  fill: ["id", "value"],
  new_password_rejected: ["reason", "min_length", "max_length", "symbols", "digits"],
  done: ["result", "reason"],
  need_human: ["reason"],
};

/** A model's answer as an action, or InvalidAnswer saying what's wrong with it (to tell the model). */
export function parseAction(text: string): Action {
  const v = extractJson(text);
  if (!isObject(v)) throw new InvalidAnswer("the answer must be one JSON object");
  const kind = v.action;
  if (typeof kind !== "string" || !Object.prototype.hasOwnProperty.call(KEYS, kind)) throw new InvalidAnswer(`"action" must be one of ${Object.keys(KEYS).join(", ")}`);
  const a = kind as Action["action"];
  for (const k of Object.keys(v)) if (k !== "action" && !KEYS[a].includes(k)) throw new InvalidAnswer(`"${k.slice(0, 40)}" isn't part of a ${a} answer`);
  const id = () => {
    if (typeof v.id !== "string" || !ID.test(v.id)) throw new InvalidAnswer(`"id" must be an element id from the page, like "e12"`);
    return v.id;
  };
  switch (a) {
    case "navigate":
    case "click":
      return { action: a, id: id() };
    case "fill": {
      const value = v.value;
      if (typeof value !== "string" || !PLACEHOLDERS.includes(value as Placeholder)) throw new InvalidAnswer(`"value" must be one of ${PLACEHOLDERS.join(", ")}`);
      return { action: "fill", id: id(), value: value as Placeholder };
    }
    case "done":
      if (v.result !== "success" && v.result !== "failure") throw new InvalidAnswer(`"result" must be "success" or "failure"`);
      return { action: "done", result: v.result, reason: reasonOf(v.reason) };
    case "need_human":
      return { action: "need_human", reason: reasonOf(v.reason) || "the page needs the user" };
    case "new_password_rejected": {
      const num = (k: string) => {
        const n = v[k];
        if (n === undefined || n === null) return undefined;
        if (typeof n !== "number" || !Number.isInteger(n) || n < 4 || n > 128) throw new InvalidAnswer(`"${k}" must be a whole number of characters`);
        return n;
      };
      const bool = (k: string) => {
        const b = v[k];
        if (b === undefined || b === null) return undefined;
        if (typeof b !== "boolean") throw new InvalidAnswer(`"${k}" must be true or false`);
        return b;
      };
      const constraints: Constraints = { minLength: num("min_length"), maxLength: num("max_length"), symbols: bool("symbols"), digits: bool("digits") };
      for (const k of Object.keys(constraints) as (keyof Constraints)[]) if (constraints[k] === undefined) delete constraints[k];
      return { action: "new_password_rejected", reason: reasonOf(v.reason), constraints };
    }
  }
}

/** Where the run is, for checking that an action makes sense now. */
export interface RunState {
  /** a new password was filled into the page */
  newFilled: boolean;
  /** the change was submitted (a click after a new password was filled) */
  submitted: boolean;
  hasUsername: boolean;
  hasOtp: boolean;
}

/** Labels of things a password change must never click. */
export const DANGEROUS =
  /\b(delete|deleting|remove|deactivate|disable|erase|terminate|revoke|unsubscribe|purchase|buy|pay|upgrade|transfer)\b|\b(sign|log) ?out\b|\bclose (my |your |the )?account\b|\bcancel (my |your )?(subscription|account|membership|plan)\b|\breset (all|everything)\b/i;

/** Text that says a field takes a user name or email (where USERNAME may go). */
const USERNAME_HINT = /user|login|e-?mail|account|ident|member|handle/i;
const OTP_HINT = /one[-_ ]?time|\botp\b|totp|2fa|mfa|two[-_ ]?factor|verification|security code|auth(entication|enticator)? ?code|passcode|\bcode\b/i;

/** Why an action can't be done on this page now, or null. The reason is told to the model. */
export function actionProblem(a: Action, view: ModelView, s: RunState): string | null {
  if (a.action === "done") return a.result === "success" && !s.submitted ? "the change hasn't been submitted yet: fill the form and click its submit button first" : null;
  if (a.action === "need_human") return null;
  if (a.action === "new_password_rejected") return s.submitted ? null : "no new password was submitted yet";
  const field = view.fields.find((f) => f.id === a.id);
  const button = view.buttons.find((b) => b.id === a.id);
  const link = view.links.find((l) => l.id === a.id);
  if (!field && !button && !link) return `there is no element ${a.id} on this page`;
  if (a.action === "navigate") {
    if (!link) return `${a.id} isn't a link`;
    if (link.external) return `${a.id} goes to another site (${link.external}); only links on this site can be followed`;
    if (DANGEROUS.test(link.text)) return `${a.id} ("${link.text}") isn't something a password change may open`;
    return null;
  }
  if (a.action === "click") {
    if (field) return `${a.id} is a field: fill it instead`;
    if (link?.external) return `${a.id} goes to another site (${link.external})`;
    const label = button?.text ?? link?.text ?? "";
    if (DANGEROUS.test(label)) return `${a.id} ("${label}") isn't something a password change may click`;
    if (button?.disabled) return `${a.id} is disabled`;
    return null;
  }
  // fill
  if (!field) return `${a.id} isn't a field`;
  const hints = [field.label, field.name, field.autocomplete, field.placeholder].filter(Boolean).join(" ");
  switch (a.value) {
    case "CURRENT_PASSWORD":
    case "NEW_PASSWORD":
    case "CONFIRM_NEW_PASSWORD":
      return field.type === "password" ? null : `${a.id} isn't a password field; a password only goes into a password field`;
    case "USERNAME":
      if (!s.hasUsername) return "this login has no username";
      if (!["text", "email", "tel"].includes(field.type)) return `${a.id} isn't a text field`;
      return field.type === "email" || USERNAME_HINT.test(hints) ? null : `${a.id} doesn't look like a username or email field`;
    case "OTP":
      if (!s.hasOtp) return "this login has no one-time password; answer need_human";
      if (!["text", "tel", "number", "password"].includes(field.type)) return `${a.id} can't take a code`;
      return /one-time-code/i.test(field.autocomplete ?? "") || OTP_HINT.test(hints) ? null : `${a.id} doesn't look like a code field`;
  }
}
