"use client";
import { ApiError, fromB64 } from "@openpassword/core";
import { api } from "@/lib/client";
import { desktopBridge, forgetDesktopAccount } from "@/lib/desktop";
import { AccountKeyRejected, FriendlyError, activeKnown, unlockWithAccountKey, useVault } from "@/lib/vault";
import { t } from "@openpassword/core";

export interface BiometricUnlockResult {
  ok: boolean;
  /** the person cancelled the Touch ID / Windows Hello prompt */
  cancelled?: boolean;
  /** Touch ID worked, but the password is needed (the server session ended) */
  needsPassword?: boolean;
  error?: string;
}

let running: Promise<BiometricUnlockResult> | null = null;

/** Reasons a server ends a session for good; the device must drop what it keeps for the account. */
const WIPE_REASONS = new Set(["secret_key_changed", "device_removed", "recovered"]);

/** The server's message when this device's session was revoked for one of those reasons (null otherwise). */
async function revocation(): Promise<string | null> {
  try {
    await api.me();
    return null;
  } catch (e) {
    if (!(e instanceof ApiError) || e.code !== "session_revoked") return null;
    const d = (e.data ?? {}) as { reason?: string; wipe?: boolean };
    return d.wipe || WIPE_REASONS.has(d.reason ?? "") ? e.message : null;
  }
}

/** When the vault last went from unlocked to locked in this window (0: not since the page loaded). */
let lastLock = 0;
useVault.subscribe((s, prev) => {
  if (prev.phase === "unlocked" && s.phase === "locked") lastLock = Date.now();
});
export const lockedAt = () => lastLock;

/** "Windows Hello" or "Touch ID", for what this computer's desktop app offers */
export const biometricName = (kind: "touchid" | "hello" | null | undefined) => (kind === "hello" ? "Windows Hello" : "Touch ID");

/** Desktop app: Touch ID / Windows Hello → the account key from the OS-protected store → unlock (see unlockWithAccountKey). */
export function biometricUnlock(): Promise<BiometricUnlockResult> {
  running ??= (async (): Promise<BiometricUnlockResult> => {
    const b = desktopBridge();
    const k = activeKnown();
    if (!b || !k) return { ok: false, error: t("Quick unlock isn't available.") };
    const key = await b.biometrics.unlock(k.userId).catch(() => null);
    if (!key) {
      const status = await b.biometrics.status(k.userId).catch(() => null);
      return { ok: false, cancelled: true, error: t("{biometricName} was cancelled.", { biometricName: biometricName(status?.kind) }) };
    }
    const raw = fromB64(key);
    try {
      if (await unlockWithAccountKey(raw)) return { ok: true };
      // The session ended. If the server says why — the Secret Key was replaced or this device removed — what
      // this computer keeps for the account (Touch ID unlock, AutoFill) goes right away.
      const revoked = await revocation();
      if (revoked) {
        forgetDesktopAccount(k.userId);
        return { ok: false, needsPassword: true, error: revoked };
      }
      return { ok: false, needsPassword: true, error: t("Enter your account password to unlock.") };
    } catch (e) {
      if (e instanceof AccountKeyRejected) await b.biometrics.disable(k.userId).catch(() => {});
      return { ok: false, error: e instanceof FriendlyError ? e.message : t("Couldn't unlock.") };
    } finally {
      raw.fill(0);
    }
  })().finally(() => {
    running = null;
  });
  return running;
}
