import { HttpError, accountById, json, route } from "@/server/http";
import { SSO_SIGNUP_COOKIE, openCookie, readCookie } from "@/server/sso";
import { msg } from "@openpassword/core";

export const GET = route(async (req) => {
  const p = openCookie<{ email: string; accountId: string; name: string }>(readCookie(req, SSO_SIGNUP_COOKIE));
  if (!p) throw new HttpError(401, "expired", msg("Your single sign-on session expired. Start again from your invitation."));
  const acc = accountById(p.accountId)!;
  return json({ email: p.email, name: p.name, accountName: acc.name, recoveryPublicKey: acc.recovery_public_key ? JSON.parse(acc.recovery_public_key) : null });
});
