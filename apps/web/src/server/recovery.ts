import "server-only";
import { all, one, run, tx } from "./db";
import { HttpError, accountById, appUrl, clientIp, logActivity, type UserRow } from "./http";
import { sendMail } from "./mail";

/**
 * Admin-assisted account recovery safeguards.
 *
 * While an administrator's recovery is waiting for the person to set a new password (state `recovery`), the
 * person's current password + Secret Key (and two-factor, when on) still work. Signing in with them proves the
 * person still has their keys, so the recovery isn't needed — or wasn't started in their interest. The sign-in
 * then cancels it: the recovery link stops working, the administrators who started it and the person are
 * emailed, the activity log records it, and a new recovery for that person can't start for a cooldown period.
 *
 * Single sign-on sign-ins don't cancel a recovery: the identity provider proves who someone is, not that they
 * still have a trusted device holding their keys — which is what recovery restores for SSO members.
 */

const DEFAULT_COOLDOWN_HOURS = 24;

/** RECOVERY_COOLDOWN_HOURS (default 24; 0 = no cooldown). */
export function recoveryCooldownMs(): number {
  const raw = process.env.RECOVERY_COOLDOWN_HOURS;
  const h = raw === undefined || raw.trim() === "" ? DEFAULT_COOLDOWN_HOURS : Number(raw);
  return (Number.isFinite(h) && h >= 0 ? h : DEFAULT_COOLDOWN_HOURS) * 3600_000;
}

const when = (t: number) => new Date(t).toUTCString().replace(/:\d\d GMT$/, " UTC");

/** Refuses to start a recovery right after the person cancelled the previous one by signing in. */
export function assertRecoveryAllowed(u: UserRow) {
  const until = (u.recovery_cancelled_at ?? 0) + recoveryCooldownMs();
  if (u.recovery_cancelled_at && Date.now() < until) {
    throw new HttpError(
      409,
      "recovery_cooldown",
      `${u.name} signed in with their current account password on ${when(u.recovery_cancelled_at)}, which cancelled the last recovery. ` +
        `A new recovery can be started after ${when(until)}.`,
      { extra: { until } },
    );
  }
}

/** Administrators who started the recovery that is in progress for this person. */
function startedBy(u: UserRow): { id: string; name: string; email: string }[] {
  return all<{ id: string; name: string; email: string }>(
    `SELECT DISTINCT a.user_id id, s.name, s.email FROM activity a JOIN users s ON s.id = a.user_id
      WHERE a.account_id = ? AND a.action = 'recovery.start' AND a.target_id = ?
        AND a.created_at >= COALESCE((SELECT MAX(created_at) FROM activity WHERE account_id = ? AND target_id = ?
                                         AND action IN ('recovery.cancel', 'recovery.complete', 'recovery.cancel_signin')), 0)
        AND s.state = 'active'`,
    u.account_id,
    u.id,
    u.account_id,
    u.id,
  );
}

/**
 * Called once the person has fully signed in (password, and two-factor when it's on) while in state `recovery`:
 * cancels the recovery and returns the updated user. Other states are returned unchanged.
 */
export function cancelRecoveryOnSignin(req: Request, user: UserRow, device: string): UserRow {
  if (user.state !== "recovery") return user;
  const now = Date.now();
  const admins = startedBy(user);
  const cancelled = tx(() => {
    const r = run(
      "UPDATE users SET state = 'active', recovery_token_hash = NULL, recovery_started_at = NULL, recovery_cancelled_at = ? WHERE id = ? AND state = 'recovery'",
      now,
      user.id,
    );
    if (!r.changes) return false; // someone else changed it meanwhile (completed step 2, or an admin cancelled)
    logActivity(req, user.account_id, user.id, "recovery.cancel_signin", { type: "user", id: user.id }, { device, startedBy: admins.map((a) => a.id) });
    return true;
  });
  const fresh = one<UserRow>("SELECT * FROM users WHERE id = ?", user.id)!;
  if (!cancelled) return fresh;

  const account = accountById(user.account_id);
  const ip = clientIp(req);
  const until = now + recoveryCooldownMs();
  const where = `on ${device}${ip ? ` (IP ${ip})` : ""}`;
  // Notify whoever started it; if that can't be told (e.g. they left), the account's owners and administrators.
  const notify = admins.length
    ? admins
    : all<{ id: string; name: string; email: string }>(
        "SELECT id, name, email FROM users WHERE account_id = ? AND role IN ('owner','admin') AND state = 'active' AND kind = 'person'",
        user.account_id,
      );
  for (const a of notify) {
    void sendMail({
      to: a.email,
      subject: `Account recovery for ${user.name} was cancelled`,
      title: "Account recovery cancelled",
      paragraphs: [
        `${user.name} (${user.email}) just signed in with their current account password ${where}, so the account recovery ` +
          `${admins.length ? "you started" : "in progress"} was cancelled and its recovery link no longer works.`,
        recoveryCooldownMs()
          ? `If ${user.name} still needs to be recovered, you can start a new recovery after ${when(until)}.`
          : `If ${user.name} still needs to be recovered, you can start a new recovery.`,
      ],
      action: { label: "Open People", url: `${appUrl(req)}/admin/people` },
    });
  }
  void sendMail({
    to: user.email,
    subject: `Account recovery for your ${account?.name ?? "OpenPassword"} account was cancelled`,
    title: "Account recovery cancelled",
    paragraphs: [
      `${admins.length ? admins.map((a) => a.name).join(", ") : "An administrator"} had started recovering your OpenPassword account. ` +
        `Because you signed in with your current account password ${where}, the recovery was cancelled and its recovery link no longer works.`,
      "If this wasn't you, change your account password now and contact your administrator.",
    ],
    action: { label: "Open OpenPassword", url: `${appUrl(req)}/app` },
  });
  return fresh;
}
