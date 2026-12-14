import type { RegistrationResponseJSON } from "@openpassword/core";
import { newRecoveryCodes, requireUser, throttle } from "@/server/auth";
import { one, run } from "@/server/db";
import { appUrl, body, json, logActivity, route, type UserRow } from "@/server/http";
import { sendMail } from "@/server/mail";
import { registerSecurityKey, securityKeysOf, toSecurityKey } from "@/server/mfa";

export const GET = route(async (req) => {
  const { user } = requireUser(req, { mfaExempt: true });
  return json(securityKeysOf(user.id).map(toSecurityKey));
});

/** Registers a security key (verified against the challenge from /options). Turns two-factor on if it was off. */
export const POST = route(async (req) => {
  const { user, account } = requireUser(req, { mfaExempt: true });
  throttle(`webauthn-register:${user.id}`, 10);
  const b = await body<{ name: string; credential: RegistrationResponseJSON }>(req, 100_000);
  const row = await registerSecurityKey(req, user, b.name, b.credential);
  const fresh = one<UserRow>("SELECT * FROM users WHERE id = ?", user.id)!;
  const codes = fresh.mfa_enabled_at ? null : newRecoveryCodes();
  if (codes) run("UPDATE users SET mfa_enabled_at = ?, mfa_recovery = ? WHERE id = ?", Date.now(), JSON.stringify(codes.hashed), user.id);
  logActivity(req, account.id, user.id, "mfa.security_key_add", { type: "user", id: user.id }, { key: row.name });
  void sendMail({
    to: user.email,
    subject: "A security key was added to your OpenPassword account",
    title: "Security key added",
    paragraphs: [`The security key “${row.name}” can now be used to sign in to your account as a second factor.`, "If you didn't add it, change your account password and remove the key in Settings → Security."],
    action: { label: "Open OpenPassword", url: `${appUrl(req)}/app` },
  });
  return json({ key: toSecurityKey(row), recoveryCodes: codes?.plain ?? null });
});
