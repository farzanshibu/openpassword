import { checkTotp, requireUser, throttle } from "@/server/auth";
import { run } from "@/server/db";
import { HttpError, body, logActivity, noContent, policiesOf, route } from "@/server/http";
import { mfaMethods, settleMfa } from "@/server/mfa";
import { msg } from "@openpassword/core";

/** Removes the authenticator app. Two-factor stays on while security keys remain; otherwise it turns off. */
export const POST = route(async (req) => {
  const { user, account } = requireUser(req, { mfaExempt: true });
  throttle(`mfa-disable:${user.id}`, 10);
  const m = mfaMethods(user);
  if (!m.totp) throw new HttpError(400, "not_enabled", msg("There's no authenticator app on this account."));
  if (!m.securityKeys && policiesOf(account.id).requireTwoFactor) throw new HttpError(403, "policy", msg("Your administrator requires two-factor authentication."));
  const b = await body<{ code: string }>(req);
  if (!(await checkTotp(user, String(b.code ?? "")))) throw new HttpError(400, "bad_code", msg("That code isn't right."));
  run("UPDATE users SET mfa_secret = NULL, mfa_pending_secret = NULL, mfa_last_counter = 0 WHERE id = ?", user.id);
  settleMfa(user.id);
  logActivity(req, account.id, user.id, "mfa.disable", { type: "user", id: user.id }, { method: "totp" });
  return noContent();
});
