import { checkTotp, newRecoveryCodes, requireUser, throttle } from "@/server/auth";
import { run } from "@/server/db";
import { HttpError, appUrl, body, json, logActivity, route } from "@/server/http";
import { sendMail } from "@/server/mail";
import { msg } from "@openpassword/core";

/** Confirms the authenticator app. Returns new two-factor recovery codes when this turned two-factor on. */
export const POST = route(async (req) => {
  const { user, account } = requireUser(req, { mfaExempt: true });
  throttle(`mfa-enable:${user.id}`, 10);
  const b = await body<{ code: string }>(req);
  if (!user.mfa_pending_secret) throw new HttpError(400, "no_setup", msg("Start two-factor setup first."));
  // mfa_last_counter was reset when this secret was created (see setup)
  if (!(await checkTotp(user, String(b.code ?? ""), user.mfa_pending_secret))) throw new HttpError(400, "bad_code", msg("That code isn't right. Check the time on your device and try again."));
  const wasOn = !!user.mfa_enabled_at;
  const codes = wasOn ? null : newRecoveryCodes();
  if (codes) {
    run("UPDATE users SET mfa_secret = mfa_pending_secret, mfa_pending_secret = NULL, mfa_enabled_at = ?, mfa_recovery = ? WHERE id = ?", Date.now(), JSON.stringify(codes.hashed), user.id);
  } else {
    run("UPDATE users SET mfa_secret = mfa_pending_secret, mfa_pending_secret = NULL WHERE id = ?", user.id);
  }
  logActivity(req, account.id, user.id, "mfa.enable", { type: "user", id: user.id }, { method: "totp" });
  void sendMail({
    to: user.email,
    subject: wasOn ? "Authenticator app added to your OpenPassword account" : "Two-factor authentication is on",
    title: wasOn ? "Authenticator app added" : "Two-factor authentication turned on",
    paragraphs: ["You'll now need a code from your authenticator app (or another second factor) when you sign in on a new device."],
    action: { label: "Open OpenPassword", url: `${appUrl(req)}/app` },
  });
  return json({ recoveryCodes: codes?.plain ?? [] });
});
