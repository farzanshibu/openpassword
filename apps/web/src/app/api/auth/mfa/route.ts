import type { SecondFactor } from "@openpassword/core";
import { throttle } from "@/server/auth";
import { one, run } from "@/server/db";
import { assertDuoFinished } from "@/server/duo";
import { HttpError, body, logActivity, route, sha256hex, type UserRow } from "@/server/http";
import { mfaChallengeKey, verifySecondFactor } from "@/server/mfa";
import { assertPasskeysAllowed } from "@/server/passkeys";
import { cancelRecoveryOnSignin } from "@/server/recovery";
import { completeSignin } from "@/server/signin";
import { msg } from "@openpassword/core";

/** Second step of sign-in when two-factor authentication is on: an app code, a security key, a recovery code or Duo. */
export const POST = route(async (req) => {
  const b = await body<{ mfaToken: string } & SecondFactor>(req, 100_000);
  const ch = one<{ token_hash: string; user_id: string; device_name: string; expires_at: number; attempts: number; purpose: string }>(
    "SELECT * FROM mfa_challenges WHERE token_hash = ?",
    sha256hex(String(b.mfaToken ?? "")),
  );
  if (!ch || (ch.purpose !== "signin" && ch.purpose !== "passkey") || ch.expires_at < Date.now() || ch.attempts >= 5) throw new HttpError(401, "mfa_expired", msg("This sign-in attempt expired. Start again."));
  // A Duo prompt is polled until it's finished, which mustn't count as attempts.
  if (b.duo) {
    throttle(`duo-poll:${ch.user_id}`, 150);
    assertDuoFinished(b.duo, ch.user_id);
  }
  throttle(`mfa:${ch.user_id}`, 10);
  const user = one<UserRow>("SELECT * FROM users WHERE id = ?", ch.user_id)!;
  const used = await verifySecondFactor(req, user, b, mfaChallengeKey(ch.token_hash));
  if (!used) {
    run("UPDATE mfa_challenges SET attempts = attempts + 1 WHERE token_hash = ?", ch.token_hash);
    logActivity(req, user.account_id, user.id, "signin.failed", { type: "user", id: user.id }, { reason: "mfa" });
    throw new HttpError(
      401,
      "bad_code",
      b.duo ? msg("Duo didn't approve this sign-in. Start the Duo prompt again.") : b.webauthn ? msg("That security key wasn't accepted. Use a key registered with this account.") : b.recoveryCode ? msg("That recovery code isn't valid.") : msg("That code isn't right. Check your authenticator app."),
    );
  }
  // Single use: of two requests that both passed (on any server process), only the one that removes it signs in.
  if (!one("DELETE FROM mfa_challenges WHERE token_hash = ? RETURNING token_hash", ch.token_hash)) throw new HttpError(401, "mfa_expired", msg("This sign-in attempt expired. Start again."));
  if (used === "recovery_code") logActivity(req, user.account_id, user.id, "mfa.recovery_code_used", { type: "user", id: user.id });
  // The account may have changed since the password step.
  const fresh = one<UserRow>("SELECT * FROM users WHERE id = ?", ch.user_id)!;
  if (fresh.state === "suspended") throw new HttpError(403, "suspended", msg("Your account has been suspended. Contact your administrator."));
  if (fresh.state === "recovery_pending") {
    throw new HttpError(403, "recovery", msg("Your account is being recovered. You can sign in once an administrator has finished restoring your access."));
  }
  const passkey = ch.purpose === "passkey";
  if (passkey) assertPasskeysAllowed(fresh);
  return completeSignin(req, cancelRecoveryOnSignin(req, fresh, ch.device_name), ch.device_name, {}, null, used, passkey ? "passkey" : undefined);
});
