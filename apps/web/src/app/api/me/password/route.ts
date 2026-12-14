import type { EncBlob, SrpProof } from "@openpassword/core";
import { requireProof, requireUser, validateSrpSetup } from "@/server/auth";
import { replaceCredentials } from "@/server/credentials";
import { HttpError, appUrl, body, json, logActivity, route } from "@/server/http";
import { sendMail } from "@/server/mail";
import { passkeyReminder } from "@/server/passkeys";
import { msg } from "@openpassword/core";

/**
 * Change password: proven with the current password (SRP); the client re-wraps its symmetric key. Other sessions end
 * (their devices are told the password changed). Returns the new credential stamp for this device.
 */
export const POST = route(async (req) => {
  const { user, account, sessionId } = requireUser(req, { mfaExempt: true });
  if (user.auth_method === "sso") throw new HttpError(400, "sso", msg("Your account signs in with single sign-on and has no account password."));
  const b = await body<{ proof: SrpProof; salt: string; iterations: number; verifier: string; encSymKey: EncBlob }>(req);
  await requireProof(user, b.proof);
  validateSrpSetup(b);
  if (!b.encSymKey?.ct) throw new HttpError(400, "invalid", msg("Invalid request"));
  const credentialStamp = replaceCredentials(user, b, "password", sessionId);
  logActivity(req, account.id, user.id, "user.password_change", { type: "user", id: user.id });
  void sendMail({
    to: user.email,
    subject: "Your OpenPassword account password was changed",
    title: "Account password changed",
    paragraphs: ["Your account password was just changed and your other devices were signed out.", ...passkeyReminder(user.id), "If you didn't do this, contact your administrator right away."],
    action: { label: "Open OpenPassword", url: `${appUrl(req)}/app` },
  });
  return json({ credentialStamp });
});
