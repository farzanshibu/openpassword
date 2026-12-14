import "server-only";
import { cancelResetOnSignin } from "./account-reset";
import { createSession, sessionCookie, sessionInfo } from "./auth";
import { all, one } from "./db";
import { accountById, appUrl, clientIp, json, logActivity, type UserRow } from "./http";
import { sendMail } from "./mail";
import { abortRecoveryCodeAttempts } from "./recovery-code";

/**
 * Creates the session after a successful sign-in, notifies about new devices, and builds the response. A full sign-in
 * also cancels any recovery-code recovery in progress for the person (they evidently still have their details).
 * `secondFactor`: what passed two-factor authentication, for the activity log; `method`: how they signed in.
 */
export function completeSignin(req: Request, user: UserRow, device: string, extra: Record<string, unknown> = {}, deviceId: string | null = null, secondFactor?: string, method = deviceId ? "sso" : "password"): Response {
  abortRecoveryCodeAttempts(req, user, device);
  cancelResetOnSignin(req, user, device);
  const known = all<{ device_name: string }>("SELECT device_name FROM sessions WHERE user_id = ?", user.id).some((s) => s.device_name === device);
  const firstSignin = !user.last_auth_at;
  const token = createSession(req, user.id, device, deviceId);
  logActivity(req, user.account_id, user.id, "signin", { type: "user", id: user.id }, { device, method, ...(secondFactor ? { secondFactor } : {}) });
  if (!known && !firstSignin && user.kind === "person") {
    void sendMail({
      to: user.email,
      subject: "New sign-in to your OpenPassword account",
      title: "New sign-in",
      paragraphs: [
        `Your account was just used to sign in on ${device}${clientIp(req) ? ` (IP ${clientIp(req)})` : ""}.`,
        "If this was you, there's nothing to do. If not, change your account password and sign out other devices in Settings → Devices.",
      ],
      action: { label: "Open OpenPassword", url: `${appUrl(req)}/app` },
    });
  }
  const fresh = one<UserRow>("SELECT * FROM users WHERE id = ?", user.id)!;
  return json({ ...sessionInfo(token, fresh, accountById(user.account_id)!), ...extra }, { headers: { "set-cookie": sessionCookie(token, req) } });
}
