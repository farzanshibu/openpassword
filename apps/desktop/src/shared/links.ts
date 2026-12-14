/**
 * Pure URL rules for the desktop app: which navigations stay in the app window, which go to the default browser,
 * setup-code deep links, and the sign-in URL that carries a setup code in its fragment.
 */
import { encodeSetupCode, parseSetupCode, type SetupCode } from "@openpassword/core/setup-code";

export function originOf(url: string): string | null {
  try {
    const u = new URL(url);
    if (u.protocol !== "https:" && u.protocol !== "http:") return null;
    return u.origin;
  } catch {
    return null;
  }
}

export const isSameOrigin = (url: string, origin: string | null) => !!origin && originOf(url) === origin;

export type NavigationDecision = "allow" | "external" | "block";

/**
 * The app window only ever shows the configured server. Other web links (https, and http for people who
 * still link to plain-http sites) open in the default browser; mailto: opens the mail app; everything else
 * (file:, javascript:, custom schemes…) is blocked.
 */
export function decideNavigation(url: string, origin: string | null): NavigationDecision {
  if (isSameOrigin(url, origin)) return "allow";
  let u: URL;
  try {
    u = new URL(url);
  } catch {
    return "block";
  }
  if (u.protocol === "https:" || u.protocol === "http:" || u.protocol === "mailto:") return u.username || u.password ? "block" : "external";
  return "block";
}

/** The single sign-on flow starts here; it runs in its own window (see sso.ts in the main process). */
export function isSsoStart(url: string, origin: string | null): boolean {
  if (!isSameOrigin(url, origin)) return false;
  return new URL(url).pathname === "/api/auth/sso/start";
}

export const DEEP_LINK_SCHEME = "openpassword";

/** Finds an openpassword:// setup link among command-line arguments (Windows/Linux deliver deep links that way). */
export function findDeepLink(argv: readonly string[]): string | null {
  for (const a of argv) if (typeof a === "string" && a.toLowerCase().startsWith(`${DEEP_LINK_SCHEME}://`)) return a;
  return null;
}

/** Accepts a setup code as pasted text, possibly with whitespace or wrapped in <…> or quotes. */
export function setupCodeFromText(text: string): SetupCode | null {
  const t = text.trim().replace(/^[<"'`]+|[>"'`]+$/g, "");
  const m = t.match(/openpassword:\/\/setup\?\S+/i);
  return parseSetupCode(m ? m[0] : t);
}

/**
 * Where the app window goes to finish signing in with a setup code. The email and Secret Key travel in the
 * fragment, which browsers never send to the server (so they can't end up in access logs); the web sign-in page
 * reads it, fills in the form and removes it from the address.
 */
export function signInUrl(code: SetupCode): string {
  return `${code.server}/signin?add=1#setup=${encodeURIComponent(encodeSetupCode(code))}`;
}

/** Only these may be opened from Quick Access ("Open website"). */
export function isOpenableWebsite(url: string): boolean {
  try {
    const u = new URL(url);
    return (u.protocol === "https:" || u.protocol === "http:") && !u.username && !u.password;
  } catch {
    return false;
  }
}
