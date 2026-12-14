import { throttle } from "@/server/auth";
import { body, clientIp, json, route, sha256hex } from "@/server/http";
import { newMfaTokenRow, signinMethods } from "@/server/mfa";
import { verifyRecoveryCode } from "@/server/recovery-code";
import { run } from "@/server/db";

/**
 * Recovery code, step 2: the emailed code + an SRP proof made with the recovery code. Answers with the server's proof
 * M2 and either "waiting" (the code's delay hasn't passed), a two-factor challenge, or the wrapped account key.
 */
export const POST = route(async (req) => {
  throttle(`rc-verify-ip:${clientIp(req)}`, 30, 3600_000);
  const b = await body<{ attemptId: string; emailCode: string; A: string; M1: string }>(req);
  const r = await verifyRecoveryCode(req, b);
  if ("mfaRequired" in r) {
    const mfaToken = newMfaTokenRow(r.user.id, "recovery", "recovery");
    run("UPDATE recovery_code_attempts SET mfa_token_hash = ? WHERE id = ?", sha256hex(mfaToken), r.attempt.id);
    return json({ M2: r.M2, mfaRequired: true, mfaToken, methods: signinMethods(r.user) });
  }
  return json(r);
});
