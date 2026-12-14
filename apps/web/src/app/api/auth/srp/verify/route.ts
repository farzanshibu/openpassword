import type { SrpProof } from "@openpassword/core";
import { createMfaChallenge, deviceLabel, throttle, verifySrp } from "@/server/auth";
import { one } from "@/server/db";
import { HttpError, body, clientIp, json, logActivity, route } from "@/server/http";
import { duoRequired } from "@/server/duo";
import { signinMethods } from "@/server/mfa";
import { cancelRecoveryOnSignin } from "@/server/recovery";
import { completeSignin } from "@/server/signin";
import { msg } from "@openpassword/core";

/** SRP step 2: checks the client proof M1, returns the server proof M2 and a session (or a two-factor challenge). */
export const POST = route(async (req) => {
  throttle(`srp-verify:${clientIp(req)}`, 30);
  const b = await body<SrpProof & { deviceName: string }>(req);
  const r = await verifySrp(b);
  if (!r.user) {
    if (r.failedUserId) {
      const u = one<{ account_id: string }>("SELECT account_id FROM users WHERE id = ?", r.failedUserId);
      if (u) logActivity(req, u.account_id, r.failedUserId, "signin.failed", { type: "user", id: r.failedUserId }, { device: deviceLabel(req, b.deviceName) });
    }
    throw new HttpError(401, "bad_credentials", msg("Incorrect email, Secret Key, or password."));
  }
  const { M2 } = r;
  let user = r.user;
  if (user.state === "suspended") throw new HttpError(403, "suspended", msg("Your account has been suspended. Contact your administrator."));
  if (user.state === "recovery_pending") {
    throw new HttpError(403, "recovery", msg("Your account is being recovered. You can sign in once an administrator has finished restoring your access."));
  }
  const device = deviceLabel(req, b.deviceName);
  // During an admin-started recovery (state "recovery") the current password still works: signing in with it
  // cancels the recovery — after two-factor, when that's on (see server/recovery.ts).
  if (user.mfa_enabled_at || duoRequired(user)) return json({ mfaRequired: true, mfaToken: createMfaChallenge(user.id, device), M2, methods: signinMethods(user) });
  user = cancelRecoveryOnSignin(req, user, device);
  return completeSignin(req, user, device, { M2 });
});

