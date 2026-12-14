import type { EncBlob } from "@openpassword/core";
import { deviceLabel, throttle, validateSrpSetup } from "@/server/auth";
import { replaceCredentials } from "@/server/credentials";
import { one, run } from "@/server/db";
import { removeAllPasskeys } from "@/server/passkeys";
import { HttpError, body, clientIp, logActivity, route, type UserRow } from "@/server/http";
import { notifyRecovered, takeReadyAttempt } from "@/server/recovery-code";
import { completeSignin } from "@/server/signin";
import { msg } from "@openpassword/core";

/**
 * Recovery code, step 3: the new password + Secret Key (made on the device) replace the old ones, the account key is
 * re-wrapped, every session ends (other devices are told the Secret Key changed), and this device signs in.
 */
export const POST = route(async (req) => {
  throttle(`rc-complete-ip:${clientIp(req)}`, 30, 3600_000);
  const b = await body<{ attemptId: string; token: string; salt: string; iterations: number; verifier: string; encSymKey: EncBlob; deviceName: string }>(req);
  validateSrpSetup(b);
  if (!b.encSymKey?.ct || !b.encSymKey.iv) throw new HttpError(400, "invalid", msg("Invalid request"));
  const { attempt, user } = takeReadyAttempt(b.attemptId, b.token);
  if (user.state !== "active") throw new HttpError(403, "suspended", msg("This account can't be recovered right now."));
  replaceCredentials(user, b, "recovery", null);
  // Recovery signs everything out; passkeys go too (add them again with the new password).
  removeAllPasskeys(user.id);
  run("UPDATE recovery_codes SET last_used_at = ? WHERE user_id = ?", Date.now(), user.id);
  const device = deviceLabel(req, b.deviceName);
  logActivity(req, user.account_id, user.id, "recovery_code.used", { type: "user", id: user.id }, { device, attempt: attempt.id });
  notifyRecovered(req, user, device);
  return completeSignin(req, one<UserRow>("SELECT * FROM users WHERE id = ?", user.id)!, device);
});
