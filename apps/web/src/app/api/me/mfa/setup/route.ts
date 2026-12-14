import crypto from "node:crypto";
import { buildOtpUri, toBase32 } from "@openpassword/core";
import { requireUser } from "@/server/auth";
import { run } from "@/server/db";
import { HttpError, json, route, sealSecret } from "@/server/http";
import { refuseServiceAccount } from "@/server/service-accounts";
import { msg } from "@openpassword/core";

/** Starts authenticator-app setup: a new TOTP secret to scan. Works alongside security keys. */
export const POST = route(async (req) => {
  const { user, account } = requireUser(req, { mfaExempt: true });
  refuseServiceAccount(user);
  if (user.mfa_secret && user.mfa_enabled_at) throw new HttpError(409, "enabled", msg("An authenticator app is already set up."));
  const secret = toBase32(crypto.randomBytes(20));
  const uri = buildOtpUri({ secret, algorithm: "SHA-1", digits: 6, period: 30, issuer: `OpenPassword (${account.name})`, account: user.email });
  // A new secret starts a new counter: the replay guard of an earlier secret must not refuse its first codes.
  run("UPDATE users SET mfa_pending_secret = ?, mfa_last_counter = 0 WHERE id = ?", sealSecret(uri), user.id);
  return json({ secret, uri });
});
