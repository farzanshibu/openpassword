import { normalizeEmail, throttle } from "@/server/auth";
import { HttpError, body, clientIp, json, route } from "@/server/http";
import { startRecoveryCode } from "@/server/recovery-code";
import { msg } from "@openpassword/core";

/** Recovery code, step 1: emails a 6-digit code (only when the email and code match an account) and starts SRP. */
export const POST = route(async (req) => {
  const b = await body<{ email: string; codeId: string }>(req);
  const email = normalizeEmail(b.email);
  const codeId = String(b.codeId ?? "");
  if (!/^[A-Za-z0-9_-]{22}$/.test(codeId)) throw new HttpError(400, "invalid", msg("Invalid recovery code"));
  // generous enough for a person retyping; the code itself (256 bits) can't be guessed, and only a match sends email
  throttle(`rc-start-ip:${clientIp(req)}`, 30, 3600_000);
  throttle(`rc-start-email:${email}`, 10, 3600_000);
  throttle(`rc-start-code:${codeId}`, 10, 3600_000);
  return json(await startRecoveryCode(req, email, codeId));
});
