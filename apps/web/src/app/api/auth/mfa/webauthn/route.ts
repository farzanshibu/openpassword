import { throttle } from "@/server/auth";
import { one } from "@/server/db";
import { HttpError, body, json, route, sha256hex, type UserRow } from "@/server/http";
import { assertionOptions, mfaChallengeKey } from "@/server/mfa";
import { msg } from "@openpassword/core";

/** WebAuthn request options for a pending two-factor challenge (signing in, or finishing a recovery). */
export const POST = route(async (req) => {
  const b = await body<{ mfaToken: string }>(req);
  const ch = one<{ token_hash: string; user_id: string; expires_at: number; attempts: number }>("SELECT * FROM mfa_challenges WHERE token_hash = ?", sha256hex(String(b.mfaToken ?? "")));
  if (!ch || ch.expires_at < Date.now() || ch.attempts >= 5) throw new HttpError(401, "mfa_expired", msg("This sign-in attempt expired. Start again."));
  throttle(`mfa-webauthn:${ch.user_id}`, 20);
  const user = one<UserRow>("SELECT * FROM users WHERE id = ?", ch.user_id)!;
  return json(assertionOptions(req, user, mfaChallengeKey(ch.token_hash)));
});
