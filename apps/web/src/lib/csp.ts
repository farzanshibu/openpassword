/**
 * Content-Security-Policy and the other security headers of every response.
 *
 * Pages: src/proxy.ts makes a fresh nonce for every request and sets the policy; Next.js, rendering the page at
 * request time (app/layout.tsx), puts that nonce on the script elements it emits. Everything else (API, build
 * files, public files) gets the same policy without a nonce from next.config.ts. A page and its policy travel in
 * one response, so the copy the service worker keeps for offline use stays consistent with itself (public/sw.js).
 * Inline scripts and styles of the app's own are allowed by their SHA-256 (src/lib/inline-assets.ts).
 *
 * Imported by next.config.ts, so: no "server-only", no path aliases.
 */
import { createHash } from "node:crypto";
import { KIT_CSS, THEME_SCRIPT, TRUSTED_TYPES_SCRIPT } from "./inline-assets.ts";

/** Have I Been Pwned's k-anonymity range API: Watchtower's breached-password check runs in the browser. */
export const PWNED_PASSWORDS_ORIGIN = "https://api.pwnedpasswords.com";
export const CSP_REPORT_PATH = "/api/csp-report";

export const cspHash = (text: string) => `'sha256-${createHash("sha256").update(text, "utf8").digest("base64")}'`;

/** Trusted Types policies the app may create: the fallback one, the Emergency Kit's print window, Next.js's. */
export const TRUSTED_TYPES_POLICIES = ["default", "opw-print", "nextjs"];

export interface CspOptions {
  /** `next dev`: allows what React's and Turbopack's development builds need */
  dev?: boolean;
  /** the request's nonce (pages only, see src/proxy.ts) */
  nonce?: string;
}

export function cspDirectives(opts: CspOptions = {}): Record<string, string[]> {
  const dev = !!opts.dev;
  const directives: Record<string, string[]> = {
    // Everything not listed below is refused (frames, media, plugins, prefetch…).
    "default-src": ["'none'"],
    // Script files from this origin; inline scripts only with the request's nonce (Next.js's) or by hash (ours).
    // No 'unsafe-eval', no 'unsafe-inline'. 'strict-dynamic' isn't used: it would let trusted scripts load scripts
    // from any origin. `next dev` needs eval (React's debug stacks) and its inline bootstrap.
    "script-src": dev
      ? ["'self'", "'unsafe-eval'", "'unsafe-inline'"]
      : ["'self'", ...(opts.nonce ? [`'nonce-${opts.nonce}'`] : []), cspHash(THEME_SCRIPT), cspHash(TRUSTED_TYPES_SCRIPT)],
    // no inline event handlers (onclick="…"), ever
    "script-src-attr": ["'none'"],
    // Stylesheet files from this origin and the Emergency Kit's stylesheet by hash; no other <style> element.
    "style-src": dev ? ["'self'", "'unsafe-inline'"] : ["'self'", cspHash(KIT_CSS)],
    "style-src-elem": dev ? ["'self'", "'unsafe-inline'"] : ["'self'", cspHash(KIT_CSS)],
    // style="…" attributes: React renders computed sizes/colours (strength meters, avatars, icons) as inline
    // style attributes in server-rendered HTML. Attribute styles can't define selectors, @import or @font-face,
    // and img-src/font-src/connect-src leave CSS no way to send anything off the origin.
    "style-src-attr": ["'unsafe-inline'"],
    // Website logos come from this server (/api/icons); QR codes are data: URLs; attachment previews blob: URLs.
    "img-src": ["'self'", "data:", "blob:"],
    "font-src": ["'self'"],
    "connect-src": ["'self'", PWNED_PASSWORDS_ORIGIN, ...(dev ? ["ws:", "wss:"] : [])],
    // the offline service worker (public/sw.js)
    "worker-src": ["'self'"],
    "manifest-src": ["'self'"],
    "object-src": ["'none'"],
    "base-uri": ["'none'"],
    "form-action": ["'self'"],
    "frame-ancestors": ["'none'"],
    // report-uri, not report-to: Chrome ignores report-uri when report-to is present, and only uploads Reporting
    // API reports to https endpoints, so a server on plain http (a LAN install) would never hear of a violation.
    "report-uri": [CSP_REPORT_PATH],
  };
  // Enforced, not report-only: strings can't reach script sinks (innerHTML, script.src, document.write…) except
  // through a policy. See TRUSTED_TYPES_SCRIPT for what the default policy lets through. On pages only (the ones
  // with a nonce): a Web Worker takes its policy from its script's response and has no default policy, so Turbopack's
  // worker loader (importScripts) couldn't start one.
  if (!dev && opts.nonce) {
    directives["require-trusted-types-for"] = ["'script'"];
    directives["trusted-types"] = TRUSTED_TYPES_POLICIES;
  }
  return directives;
}

export function contentSecurityPolicy(opts: CspOptions = {}): string {
  return Object.entries(cspDirectives(opts))
    .map(([k, v]) => `${k} ${v.join(" ")}`)
    .join("; ");
}

/** Headers for every response (pages, API, static files). On pages, src/proxy.ts replaces the policy. */
export function securityHeaders(opts: { dev?: boolean } = {}): { key: string; value: string }[] {
  return [
    { key: "Content-Security-Policy", value: contentSecurityPolicy(opts) },
    // for browsers without frame-ancestors
    { key: "X-Frame-Options", value: "DENY" },
    { key: "X-Content-Type-Options", value: "nosniff" },
    { key: "Referrer-Policy", value: "no-referrer" },
    // No cross-origin window keeps a handle on the app (window.opener, named targets), and no other origin can
    // embed its responses as no-cors subresources.
    { key: "Cross-Origin-Opener-Policy", value: "same-origin" },
    { key: "Cross-Origin-Resource-Policy", value: "same-origin" },
    { key: "Origin-Agent-Cluster", value: "?1" },
    // geolocation: "Use my position" when adding a place to an item (the browser still asks)
    {
      key: "Permissions-Policy",
      value: "geolocation=(self), camera=(), microphone=(), payment=(), usb=(), serial=(), hid=(), bluetooth=(), midi=(), display-capture=(), browsing-topics=()",
    },
  ];
}
