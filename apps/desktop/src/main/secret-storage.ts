import { safeStorage, session } from "electron";
import { isWeakBackend } from "../shared/keyring.ts";
import { biometricBypass } from "./env.ts";
import { t } from "@openpassword/core/i18n/index";

/** Call after app ready. */
export function weakSecretStorage(): boolean {
  if (process.platform !== "linux" || biometricBypass()) return false;
  return isWeakBackend(process.platform, safeStorage.getSelectedStorageBackend?.() ?? null);
}

/** Why nothing secret may be kept with safeStorage here (null: it may). */
export function secretStorageReason(): string | null {
  if (weakSecretStorage()) return t("This computer has no keyring (GNOME Keyring or KWallet), so the unlock key can't be stored safely.");
  if (!safeStorage.isEncryptionAvailable()) return t("The system keychain isn't available, so the unlock key can't be stored safely.");
  return null;
}

/** Call once after app ready, before any window. */
export function initSecretStorage() {
  // Tests with the Touch ID stand-in also stand in a keychain: Playwright starts Electron with --password-store=basic,
  // where safeStorage refuses to encrypt. Never in a packaged app (env.ts).
  if (process.platform === "linux" && biometricBypass()) safeStorage.setUsePlainTextEncryption(true);
  else keepSessionInMemory();
}

/**
 * Without a keyring, the cookie store is only obfuscated, so the server session isn't written to it: the session cookie
 * is kept in memory only, and after quitting the app the person signs in again with their password.
 */
function keepSessionInMemory() {
  if (!weakSecretStorage()) return;
  const cookies = session.defaultSession.cookies;
  cookies.on("changed", (_e, c, _cause, removed) => {
    if (removed || c.session || c.name !== "opw_session" || !c.domain) return;
    const host = c.domain.replace(/^\./, "");
    const url = `${c.secure ? "https" : "http"}://${host}${c.path ?? "/"}`;
    void cookies.set({ url, name: c.name, value: c.value, path: c.path, secure: c.secure, httpOnly: c.httpOnly, sameSite: c.sameSite }).catch((e) => console.error("OpenPassword: couldn't keep the session in memory only", e));
  });
  console.warn("OpenPassword: no keyring found; the server session is kept in memory only (you'll sign in again after quitting).");
}
