import type { EncBlob, SrpProof } from "@openpassword/core";
import { requireProof, requireUser, throttle, validateSrpSetup } from "@/server/auth";
import { replaceCredentials } from "@/server/credentials";
import { all } from "@/server/db";
import { HttpError, appUrl, body, clientIp, json, logActivity, route } from "@/server/http";
import { sendMail } from "@/server/mail";
import { passkeyReminder } from "@/server/passkeys";
import { msg } from "@openpassword/core";

/**
 * Regenerate the Secret Key (e.g. after losing a device or an Emergency Kit). The device made a new Secret Key, a new
 * salt and SRP verifier and re-wrapped the account key with the new unlock key. Every other session ends and their
 * devices are told the Secret Key changed (they need the new Emergency Kit to sign in again). The account's keys stay
 * the same, so vaults don't need re-sharing.
 */
export const POST = route(async (req) => {
  const { user, account, sessionId } = requireUser(req, { mfaExempt: true });
  if (user.auth_method === "sso") throw new HttpError(400, "sso", msg("Your account signs in with single sign-on and has no Secret Key."));
  throttle(`secret-key:${user.id}`, 5, 3600_000);
  const b = await body<{ proof: SrpProof; salt: string; iterations: number; verifier: string; encSymKey: EncBlob }>(req);
  await requireProof(user, b.proof);
  validateSrpSetup(b);
  const others = all<{ device_name: string }>("SELECT device_name FROM sessions WHERE user_id = ? AND id != ? AND expires_at > ?", user.id, sessionId, Date.now());
  const credentialStamp = replaceCredentials(user, b, "secret_key", sessionId);
  logActivity(req, account.id, user.id, "user.secret_key_regenerate", { type: "user", id: user.id }, { signedOut: others.length });
  const ip = clientIp(req);
  void sendMail({
    to: user.email,
    subject: "Your OpenPassword Secret Key was replaced",
    title: "New Secret Key",
    paragraphs: [
      `Your Secret Key was just replaced${ip ? ` from IP ${ip}` : ""}. Your old Secret Key and Emergency Kit no longer work.`,
      others.length
        ? `${others.length} other device${others.length === 1 ? " was" : "s were"} signed out (${[...new Set(others.map((o) => o.device_name))].join(", ")}). They need the new Secret Key to sign in again.`
        : "No other devices were signed in.",
      ...passkeyReminder(user.id),
      "If you didn't do this, someone knows your password and has one of your devices: contact the people who run your OpenPassword server.",
    ],
    action: { label: "Open OpenPassword", url: `${appUrl(req)}/app` },
  });
  return json({ credentialStamp });
});
