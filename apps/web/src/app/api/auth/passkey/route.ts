import type { AuthenticationResponseJSON, EncBlob } from "@openpassword/core";
import { createMfaChallenge, deviceLabel, throttle } from "@/server/auth";
import { duoRequired } from "@/server/duo";
import { HttpError, body, clientIp, json, route } from "@/server/http";
import { signinMethods } from "@/server/mfa";
import { assertPasskeysAllowed, verifyPasskeySignin } from "@/server/passkeys";
import { cancelRecoveryOnSignin } from "@/server/recovery";
import { completeSignin } from "@/server/signin";
import { msg } from "@openpassword/core";

/**
 * Passkey sign-in, step 2. A passkey with user verification is two factors, so the person's own authenticator app and
 * security keys aren't asked for; Duo is, when the account requires it (an administrator's policy).
 */
export const POST = route(async (req) => {
  throttle(`passkey:${clientIp(req)}`, 30);
  const b = await body<{ challengeId: string; credential: AuthenticationResponseJSON; deviceName: string; email?: string }>(req, 100_000);
  const { user: found, passkey } = await verifyPasskeySignin(req, b.challengeId, b.credential);
  throttle(`passkey-user:${found.id}`, 20);
  // unlocking one particular account: don't sign in to another one by mistake
  if (b.email && found.email !== String(b.email).trim().toLowerCase()) {
    throw new HttpError(401, "passkey_other_account", `That passkey belongs to ${found.email}, not this account.`);
  }
  assertPasskeysAllowed(found);
  if (found.state === "suspended") throw new HttpError(403, "suspended", msg("Your account has been suspended. Contact your administrator."));
  if (found.state === "recovery_pending") {
    throw new HttpError(403, "recovery", msg("Your account is being recovered. You can sign in once an administrator has finished restoring your access."));
  }
  const device = deviceLabel(req, b.deviceName);
  const extra = { email: found.email, encSymKey: JSON.parse(passkey.enc_sym_key) as EncBlob };
  if (duoRequired(found)) return json({ mfaRequired: true, mfaToken: createMfaChallenge(found.id, device, "passkey"), methods: signinMethods(found), ...extra });
  return completeSignin(req, cancelRecoveryOnSignin(req, found, device), device, extra, null, undefined, "passkey");
});
