import { normalizeEmail, throttle } from "@/server/auth";
import { appUrl, body, clientIp, json, route } from "@/server/http";
import { requireSignupsOpen, startEmailVerification } from "@/server/signup";

/** Sign-up, step 1: email a 6-digit code to the address. */
export const POST = route(async (req) => {
  requireSignupsOpen();
  const b = await body<{ email?: string }>(req);
  const email = normalizeEmail(b.email);
  throttle(`signup-email:${clientIp(req)}`, 30, 3_600_000); // a whole office or household can share one address
  throttle(`signup-email:${email}`, 5, 3_600_000);
  return json(await startEmailVerification(email, `${appUrl(req)}/signin`));
});
