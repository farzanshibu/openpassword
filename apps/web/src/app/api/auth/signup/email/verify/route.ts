import { throttle } from "@/server/auth";
import { body, clientIp, json, need, route } from "@/server/http";
import { verifyEmailCode } from "@/server/signup";

/** Sign-up, step 2: exchange the emailed code for the token the signup request presents. */
export const POST = route(async (req) => {
  throttle(`signup-verify:${clientIp(req)}`, 30, 600_000);
  const b = await body<{ verificationId?: string; code?: string }>(req);
  const id = String(need(b.verificationId, "verificationId"));
  const code = String(need(b.code, "code")).replace(/\D/g, "");
  return json(verifyEmailCode(id, code));
});
