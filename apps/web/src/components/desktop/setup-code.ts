"use client";
import { parseSetupCode, type SetupCode } from "@openpassword/core";
import { t } from "@openpassword/core";

/**
 * Setup codes on the sign-in page ("Set up another device"): pasted into the email or Secret Key field in any
 * browser, or handed over by the desktop app in the URL fragment (#setup=…), which never reaches the server.
 */
export type SetupFill = { ok: true; email: string; secretKey: string } | { ok: false; error: string };

const pattern = /openpassword:\/\/setup\?\S+/i;

/** Text that contains a setup code → what to fill in; null when it isn't a setup code at all. */
export function setupFillFromText(text: string): SetupFill | null {
  const m = text.trim().match(pattern);
  if (!m) return null;
  return fromCode(parseSetupCode(m[0]));
}

function fromCode(code: SetupCode | null): SetupFill {
  if (!code) return { ok: false, error: t("That setup code isn't valid. Show it again on a device that's signed in (Settings → Devices).") };
  if (code.server !== window.location.origin) return { ok: false, error: t("This setup code is for {server}. Open that address to sign in.", { server: code.server }) };
  return { ok: true, email: code.email, secretKey: code.secretKey };
}

/** Reads a setup code from the page address (#setup=…) and removes it from the address right away. */
export function takeSetupFromLocation(): SetupFill | null {
  const hash = window.location.hash;
  if (!hash.startsWith("#setup=")) return null;
  window.history.replaceState(window.history.state, "", window.location.pathname + window.location.search);
  let text = "";
  try {
    text = decodeURIComponent(hash.slice("#setup=".length));
  } catch {
    /* malformed */
  }
  return fromCode(parseSetupCode(text));
}
