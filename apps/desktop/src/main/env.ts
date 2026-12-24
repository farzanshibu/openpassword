import { app } from "electron";

/**
 * Test hooks. They only exist in a development checkout (never in a packaged app, where app.isPackaged is
 * true) and only when the test runner sets OPENPASSWORD_DESKTOP_TEST=1.
 */
export const isTestMode = () => !app.isPackaged && process.env.OPENPASSWORD_DESKTOP_TEST === "1";

/** Development/test only: a language tag instead of the system's. */
export const testLocale = (): string | null => (isTestMode() && process.env.OPENPASSWORD_DESKTOP_TEST_LANG) || null;

/** Development/test only: "approve" or "deny" instead of showing the Touch ID prompt. */
export function biometricBypass(): "approve" | "deny" | null {
  if (!isTestMode()) return null;
  const v = process.env.OPENPASSWORD_DESKTOP_TEST_BIOMETRICS;
  return v === "approve" || v === "deny" ? v : null;
}

/** Development/test only: a script that stands in for the Windows Hello helper (tests/fake-hello.mjs), on any platform. */
export const fakeHelloHelper = (): string | null => (isTestMode() && process.env.OPENPASSWORD_DESKTOP_TEST_HELLO) || null;

/** Development/test only: a script that stands in for the macOS helper of text snippets (tests/fake-snippets.mjs). */
export const fakeSnippetHelper = (): string | null => (isTestMode() && process.env.OPENPASSWORD_DESKTOP_TEST_SNIPPETS) || null;

/** Development/test only: a number from the environment, e.g. a shorter idle-check interval. */
export function testNumber(name: string, fallback: number): number {
  if (!isTestMode()) return fallback;
  const n = Number(process.env[name]);
  return Number.isFinite(n) && n > 0 ? n : fallback;
}
