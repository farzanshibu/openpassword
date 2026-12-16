import "server-only";
import type { RecoveryOverview } from "@/lib/recovery-types";
import { pendingReset, resetDelayHours, resetEnabled, sweepResets } from "./account-reset";
import { all, claimJob, one } from "./db";
import { openRequests, readyContacts, contactsOf, sweepEmergency } from "./emergency";
import { logger } from "./log";
import { policiesOf, type AccountRow, type UserRow } from "./http";
import { recoveryCodeStatus, recoveryCodesAllowed } from "./recovery-code";

const count = (sql: string, ...p: (string | number)[]) => one<{ n: number }>(sql, ...p)!.n;

export function recoveryOverview(u: UserRow, a: AccountRow): RecoveryOverview {
  const code = recoveryCodeStatus(u.id);
  const passkeysAllowed = u.kind === "person" && u.auth_method === "password" && policiesOf(a.id).passkeySignIn;
  const passkeys = count("SELECT COUNT(*) n FROM account_passkeys WHERE user_id = ?", u.id);
  const sso = u.auth_method === "sso";
  const devices = sso
    ? count("SELECT COUNT(*) n FROM devices WHERE user_id = ? AND state = 'active'", u.id)
    : count("SELECT COUNT(*) n FROM sessions WHERE user_id = ? AND expires_at > ?", u.id, Date.now());
  const admins =
    a.type === "individual"
      ? []
      : all<{ name: string; email: string }>("SELECT name, email FROM users WHERE account_id = ? AND id != ? AND role IN ('owner','admin') AND state = 'active' AND kind = 'person' ORDER BY role DESC, name", a.id, u.id);
  const recoveryKey = !!a.recovery_public_key;
  const ready = readyContacts(u);
  const reset = pendingReset(u.id);
  return {
    recoveryCode: { available: recoveryCodesAllowed(u, a), createdAt: code?.createdAt ?? null, delayHours: code?.delayHours ?? 0 },
    passkeys: { allowed: passkeysAllowed, count: passkeys },
    devices,
    admin: { kind: a.type === "family" ? "family" : a.type === "business" ? "business" : "none", admins, recoveryKey },
    contacts: { ready, pending: contactsOf(u.id).length - ready },
    twoFactor: { on: !!u.mfa_enabled_at, recoveryCodesLeft: u.mfa_enabled_at ? (JSON.parse(u.mfa_recovery) as unknown[]).length : 0 },
    reset: { enabled: resetEnabled(), delayHours: resetDelayHours(), pending: reset ? { id: reset.id, createdAt: reset.created_at, readyAt: reset.ready_at! } : null },
    requests: openRequests(u),
    backedUp: !!code || (passkeysAllowed && passkeys > 0) || ready > 0 || (recoveryKey && admins.length > 0) || (sso && devices > 1),
  };
}

const g = globalThis as unknown as { __opwRecoverySweep?: NodeJS.Timeout };

/**
 * Reminder emails for waiting emergency requests and resets: now, then hourly (from server startup). With several server
 * processes on one database, the job_runs row lets only one of them send each hour's reminders.
 */
export function startRecoveryReminders() {
  const run = () => {
    try {
      if (!claimJob("recovery-reminders", 3600_000)) return;
      sweepEmergency();
      sweepResets();
    } catch (e) {
      logger.error("recovery reminders failed", { err: e });
    }
  };
  if (g.__opwRecoverySweep) return;
  g.__opwRecoverySweep = setInterval(run, 3600_000);
  g.__opwRecoverySweep.unref();
  run();
}
