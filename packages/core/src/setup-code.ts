/**
 * Setup codes ("Set up another device"): everything a new device needs to sign in to an account except the
 * account password — the server address, the email address and the Secret Key. Shown as a QR code by a device
 * that's already signed in; scanned or pasted by the mobile app, desktop app, browser extension or CLI.
 *
 *   openpassword://setup?v=1&server=https%3A%2F%2Fvault.example.com&email=me%40example.com&key=K2-XXXXXX-…
 *
 * The password is never part of it, so a setup code alone can't open the account (like the Emergency Kit
 * without the handwritten password).
 */
import { formatSecretKey, isValidSecretKey } from "./crypto.ts";
import { t } from "./i18n/index.ts";

export const SETUP_CODE_SCHEME = "openpassword:";

export interface SetupCode {
  /** server origin, e.g. https://vault.example.com */
  server: string;
  email: string;
  /** formatted Secret Key (K2-…) */
  secretKey: string;
}

/** Accepts https anywhere, and http only for this machine (development). */
export function normalizeServerUrl(input: string): string | null {
  let url: URL;
  try {
    url = new URL(input.trim().includes("://") ? input.trim() : `https://${input.trim()}`);
  } catch {
    return null;
  }
  const local = url.hostname === "localhost" || url.hostname === "127.0.0.1" || url.hostname === "[::1]";
  if (url.protocol !== "https:" && !(url.protocol === "http:" && local)) return null;
  if (url.username || url.password) return null;
  return url.origin;
}

export function encodeSetupCode(c: SetupCode): string {
  const server = normalizeServerUrl(c.server);
  if (!server) throw new Error(t("Invalid server address"));
  if (!isValidSecretKey(c.secretKey)) throw new Error(t("Invalid Secret Key"));
  const q = new URLSearchParams({ v: "1", server, email: c.email.trim().toLowerCase(), key: formatSecretKey(c.secretKey) });
  return `${SETUP_CODE_SCHEME}//setup?${q}`;
}

/** Parses a scanned or pasted setup code; null when it isn't a valid one. */
export function parseSetupCode(text: string): SetupCode | null {
  let url: URL;
  try {
    url = new URL(text.trim());
  } catch {
    return null;
  }
  if (url.protocol !== SETUP_CODE_SCHEME || url.hostname !== "setup" || url.searchParams.get("v") !== "1") return null;
  const server = normalizeServerUrl(url.searchParams.get("server") ?? "");
  const email = (url.searchParams.get("email") ?? "").trim().toLowerCase();
  const key = url.searchParams.get("key") ?? "";
  if (!server || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || !isValidSecretKey(key)) return null;
  return { server, email, secretKey: formatSecretKey(key) };
}
