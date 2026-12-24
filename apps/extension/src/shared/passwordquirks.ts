/** Which password rules a website has in Apple's list (password-quirks-data.ts). */
import { parsePasswordRules, withFieldLengths, type PasswordRules } from "@openpassword/core";
import { PASSWORD_QUIRKS } from "./password-quirks-data.ts";
import { isPublicSuffix } from "./psl.ts";

/** what a page's password field says about the passwords it takes */
export interface FieldRules {
  passwordRules?: string;
  minLength?: number;
  maxLength?: number;
}

/** The listed rules for a page: its host's own, else the closest parent domain's. */
export function quirkFor(url: string): string | null {
  let host: string;
  try {
    host = new URL(url).hostname.toLowerCase().replace(/\.$/, "");
  } catch {
    return null;
  }
  const find = (key: string) => (Object.hasOwn(PASSWORD_QUIRKS, key) ? PASSWORD_QUIRKS[key] : null);
  const exact = find(`=${host}`) ?? find(`=${host.replace(/^www\./, "")}`);
  if (exact) return exact;
  for (let d = host; d.includes(".") && !isPublicSuffix(d); d = d.slice(d.indexOf(".") + 1)) {
    const rules = find(d);
    if (rules) return rules;
  }
  return null;
}

/**
 * The rules for a new password on this page: the list first (it exists because those sites' own forms don't say, or
 * say it wrong), then the field's `passwordrules`; either narrowed by the field's minlength / maxlength.
 */
export function rulesForSite(url: string, field: FieldRules = {}): PasswordRules | null {
  const rules = parsePasswordRules(quirkFor(url)) ?? parsePasswordRules(field.passwordRules);
  return withFieldLengths(rules, { minLength: Number(field.minLength) || 0, maxLength: Number(field.maxLength) || 0 });
}
