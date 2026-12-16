import type { SecondFactor } from "@openpassword/core";
import { throttle } from "@/server/auth";
import { one, run } from "@/server/db";
import { assertDuoFinished } from "@/server/duo";
import { HttpError, body, json, logActivity, route, sha256hex } from "@/server/http";
import { mfaChallengeKey, verifySecondFactor } from "@/server/mfa";
import { attemptForMfa, readyAfterMfa } from "@/server/recovery-code";
import { msg } from "@openpassword/core";

/** Recovery code, step 2b: the account has two-factor authentication, so a recovery needs the second factor too. */
export const POST = route(async (req) => {
  const b = await body<{ attemptId: string; mfaToken: string } & SecondFactor>(req, 100_000);
  const tokenHash = sha256hex(String(b.mfaToken ?? ""));
  const ch = one<{ token_hash: string; user_id: string; expires_at: number; attempts: number; purpose: string }>("SELECT * FROM mfa_challenges WHERE token_hash = ?", tokenHash);
  if (!ch || ch.purpose !== "recovery" || ch.expires_at < Date.now() || ch.attempts >= 5) throw new HttpError(401, "mfa_expired", msg("This recovery attempt expired. Start again."));
  const { attempt, user } = attemptForMfa(b.attemptId, tokenHash);
  if (b.duo) {
    throttle(`duo-poll:${user.id}`, 150);
    assertDuoFinished(b.duo, user.id);
  }
  throttle(`mfa:${user.id}`, 10);
  const used = await verifySecondFactor(req, user, b, mfaChallengeKey(tokenHash));
  if (!used) {
    run("UPDATE mfa_challenges SET attempts = attempts + 1 WHERE token_hash = ?", tokenHash);
    logActivity(req, user.account_id, user.id, "recovery_code.failed", { type: "user", id: user.id }, { reason: "mfa" });
    throw new HttpError(401, "bad_code", b.duo ? msg("Duo didn't approve this recovery. Start the Duo prompt again.") : b.webauthn ? msg("That security key wasn't accepted.") : b.recoveryCode ? msg("That two-factor recovery code isn't valid.") : msg("That code isn't right. Check your authenticator app."));
  }
  // Single use, also when two requests passed together (on any server process).
  if (!one("DELETE FROM mfa_challenges WHERE token_hash = ? RETURNING token_hash", tokenHash)) throw new HttpError(401, "mfa_expired", msg("This recovery attempt expired. Start again."));
  return json(readyAfterMfa(attempt, user));
});
