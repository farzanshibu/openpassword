/**
 * Links that open the app at a screen: Spotlight results, App Intents, app shortcuts, notifications, and one-time
 * password set-up links from a browser or the camera app. Pure (tests/links.test.ts); open-link.ts acts on them.
 * Any app can open these, so none of them does more than show a screen after OpenPassword is unlocked.
 */
import { CATEGORY_MAP, parseOtp, type CategoryId } from "@openpassword/core";

export type LinkAction =
  | { type: "search"; query: string }
  | { type: "new"; category: CategoryId }
  | { type: "generator" }
  | { type: "item"; id: string; account?: string }
  /** `otp` in the form a one-time password field stores */
  | { type: "code"; otp: string }
  /** a one-time password link this app can't use (counter-based, damaged) */
  | { type: "badCode" };

const CODE_LINK = /^(otpauth|otpauth-apple|apple-otpauth|steam):\/\//i;
export const isCodeLink = (text: string) => CODE_LINK.test(text.trim());

/** otpauth:// and steam:// links as they are, Apple's variants as otpauth://; null for what isn't a usable code. */
export function normalizeCodeLink(text: string): string | null {
  const link = text.trim().replace(/^(?:otpauth-apple|apple-otpauth):\/\//i, "otpauth://");
  // steam:// is also what the Steam client's own links look like (steam://openurl/…): only a bare secret is a code
  if (/^steam:\/\//i.test(link) && !/^steam:\/\/[A-Z2-7]{16,}=*\/?$/i.test(link)) return null;
  return isCodeLink(link) && parseOtp(link) ? link : null;
}

/** null: not one of ours (openpassword://setup and the router's own paths) */
export function parseLink(url: string): LinkAction | null {
  if (isCodeLink(url)) {
    const otp = normalizeCodeLink(url);
    return otp ? { type: "code", otp } : { type: "badCode" };
  }
  const m = /^openpassword:\/\/\/?([a-z]+)\/?(?:\?(.*))?$/i.exec(url.trim());
  if (!m) return null;
  const q = new URLSearchParams(m[2] ?? "");
  switch (m[1].toLowerCase()) {
    case "search":
      return { type: "search", query: (q.get("q") ?? "").slice(0, 200) };
    case "new": {
      const category = q.get("category") ?? "LOGIN";
      return { type: "new", category: (Object.hasOwn(CATEGORY_MAP, category) ? category : "LOGIN") as CategoryId };
    }
    case "generator":
      return { type: "generator" };
    case "item": {
      const id = q.get("id");
      return id ? { type: "item", id, ...(q.get("account") ? { account: q.get("account")! } : {}) } : null;
    }
    default:
      return null;
  }
}
