import type { AuthenticationResponseJSON, EncBlob } from "@openpassword/core";
import { requireUser, throttle, validateSrpSetup } from "@/server/auth";
import { replaceCredentials } from "@/server/credentials";
import { HttpError, appUrl, body, json, logActivity, route, userById } from "@/server/http";
import { sendMail } from "@/server/mail";
import { assertPasskeysAllowed, passkeyReminder, verifyPasskeySignin } from "@/server/passkeys";
import { refuseInTravelMode } from "@/server/travel";
import { msg } from "@openpassword/core";

interface Body {
  challengeId?: string;
  credential: AuthenticationResponseJSON;
  /** absent: only test that the passkey works */
  password?: { salt: string; iterations: number; verifier: string; encSymKey: EncBlob };
}

/**
 * Test a passkey, or set a new account password (and Secret Key) with one, for someone who forgot theirs. A passkey
 * already opens the whole account without them, so this gives its holder nothing new to read; it needs a fresh use of
 * the passkey (with its PIN or biometrics), not just a session, ends every other session and emails the person.
 * Get the challenge from POST /api/auth/passkey/options.
 */
export const POST = route(async (req) => {
  const { user, sessionId } = requireUser(req);
  throttle(`recovery-passkey:${user.id}`, 10);
  assertPasskeysAllowed(user);
  const b = await body<Body>(req, 100_000);
  const found = await verifyPasskeySignin(req, b.challengeId, b.credential);
  if (found.user.id !== user.id) throw new HttpError(401, "passkey_other_account", msg("That passkey belongs to another account."));
  if (!b.password) return json({ ok: true, name: found.passkey.name });
  refuseInTravelMode(user, "Turn off Travel Mode before changing your password.");
  validateSrpSetup(b.password);
  const credentialStamp = replaceCredentials(userById(user.id)!, b.password, "secret_key", sessionId);
  logActivity(req, user.account_id, user.id, "user.password_reset_passkey", { type: "user", id: user.id }, { passkey: found.passkey.name });
  void sendMail({
    to: user.email,
    subject: "Your OpenPassword account password was reset with a passkey",
    title: "New account password and Secret Key",
    paragraphs: [
      `Your passkey “${found.passkey.name}” was used to set a new account password and Secret Key. Your old Emergency Kit no longer works, and other devices were signed out.`,
      ...passkeyReminder(user.id),
      "If you didn't do this, remove that passkey and tell your administrator or the person who runs this server.",
    ],
    action: { label: "Open OpenPassword", url: `${appUrl(req)}/app` },
  });
  return json({ ok: true, credentialStamp });
});
