import { powerMonitor, session } from "electron";
import { clearAutofill } from "./autofill.ts";
import { biometricUsers, disableBiometric } from "./biometric.ts";
import { testNumber } from "./env.ts";
import { pageEvents, vaultState } from "./page-bridge.ts";
import { settings } from "./settings.ts";
import { forgetApprovals } from "./ssh-agent.ts";

/**
 * When the server ends this device's session for good — the Secret Key was replaced on another device, this device
 * was removed, or the account was recovered — what the desktop app keeps for the account goes right away: Touch ID
 * unlock (unlock-keys.json) and the AutoFill index. The vault page does this when it syncs or signs in; this also
 * covers an app that sits locked in the menu bar: it asks the server (GET /api/me with the session cookie) at start,
 * every 15 minutes and when the computer wakes up.
 */
const WIPE_REASONS = new Set(["secret_key_changed", "device_removed", "recovered"]);
/** the account the session cookie belongs to, as last seen unlocked */
let sessionUser: string | null = null;
let checking: Promise<string | null> | null = null;

/** Returns the reason when it cleared something. */
export function checkSession(): Promise<string | null> {
  checking ??= (async () => {
    const origin = settings().serverUrl;
    if (!origin) return null;
    type Revoked = { code?: string; reason?: string; wipe?: boolean };
    let body: Revoked | null;
    try {
      const res = await session.defaultSession.fetch(`${origin}/api/me`, { credentials: "include", cache: "no-store", signal: AbortSignal.timeout(10_000) });
      if (res.status !== 401) return null;
      body = (await res.json().catch(() => null)) as Revoked | null;
    } catch {
      return null; // offline: nothing to learn
    }
    if (!body || body.code !== "session_revoked" || !(body.wipe || WIPE_REASONS.has(body.reason ?? ""))) return null;
    // whose session it was: the account last unlocked here; unknown (fresh start) → every account of this server
    const users = sessionUser ? [sessionUser] : biometricUsers(origin);
    for (const u of users) {
      disableBiometric(origin, u);
      clearAutofill(origin, u);
    }
    forgetApprovals();
    return body.reason ?? "revoked";
  })().finally(() => {
    checking = null;
  });
  return checking;
}

export function initSessionWatch() {
  pageEvents.on("state", (s: { phase: string; userId: string | null }) => {
    if (s.phase === "unlocked" && s.userId) sessionUser = s.userId;
  });
  const every = testNumber("OPENPASSWORD_DESKTOP_SESSION_CHECK_MS", 15 * 60_000);
  setTimeout(() => void checkSession(), Math.min(20_000, every)).unref();
  setInterval(() => vaultState().phase !== "unlocked" && void checkSession(), every).unref();
  powerMonitor.on("resume", () => void checkSession());
  powerMonitor.on("unlock-screen", () => void checkSession());
}
