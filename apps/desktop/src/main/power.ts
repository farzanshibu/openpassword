import { powerMonitor } from "electron";
import { isTestMode, testNumber } from "./env.ts";
import { tellPage, vaultState } from "./page-bridge.ts";

/** Test hook: pretend the computer has been idle this long (null = ask the OS). Development builds only. */
let fakeIdle: number | null = null;
export function setFakeIdleSeconds(s: number | null) {
  if (isTestMode()) fakeIdle = s;
}
const systemIdleSeconds = () => (isTestMode() && fakeIdle !== null ? fakeIdle : powerMonitor.getSystemIdleTime());

export type LockReason = "suspend" | "lock-screen" | "switch-user" | "idle" | "tray" | "menu";

/**
 * Locks OpenPassword when the computer sleeps, the screen locks, the user switches away (macOS fast user switching)
 * or the computer has been idle for the auto-lock time (the smaller of the person's setting and the account
 * policy, reported by the vault page). While the person is active anywhere on the computer, the page hears
 * about it so its own in-window inactivity timer doesn't lock in the middle of using another app.
 */
export function initPowerLock(lockNow: (reason: LockReason) => void) {
  powerMonitor.on("suspend", () => lockNow("suspend"));
  powerMonitor.on("lock-screen", () => lockNow("lock-screen"));
  if (process.platform === "darwin") powerMonitor.on("user-did-resign-active", () => lockNow("switch-user"));
  const every = testNumber("OPENPASSWORD_DESKTOP_IDLE_CHECK_MS", 15_000);
  setInterval(() => {
    const st = vaultState();
    if (st.phase !== "unlocked") return;
    const idle = systemIdleSeconds();
    if (st.autoLockMinutes > 0 && idle >= st.autoLockMinutes * 60) lockNow("idle");
    else if (idle * 1000 < every * 2) tellPage({ type: "activity" });
  }, every).unref();
}

export function lockVault() {
  if (vaultState().phase === "unlocked") tellPage({ type: "lock" });
}
