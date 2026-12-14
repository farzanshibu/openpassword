import { throttle } from "@/server/auth";
import { startDuo } from "@/server/duo";
import { one } from "@/server/db";
import { HttpError, body, json, route, sha256hex, type UserRow } from "@/server/http";
import { msg } from "@openpassword/core";

/** Duo Universal Prompt for a pending two-factor challenge (signing in, or finishing a recovery). */
export const POST = route(async (req) => {
  const b = await body<{ mfaToken: string }>(req);
  const ch = one<{ user_id: string; expires_at: number; attempts: number }>("SELECT user_id, expires_at, attempts FROM mfa_challenges WHERE token_hash = ?", sha256hex(String(b.mfaToken ?? "")));
  if (!ch || ch.expires_at < Date.now() || ch.attempts >= 5) throw new HttpError(401, "mfa_expired", msg("This sign-in attempt expired. Start again."));
  throttle(`duo-start:${ch.user_id}`, 10);
  return json(await startDuo(req, one<UserRow>("SELECT * FROM users WHERE id = ?", ch.user_id)!));
});
