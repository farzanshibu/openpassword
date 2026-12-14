import type { SrpProof } from "@openpassword/core";
import { requireProof, requireUser } from "@/server/auth";
import { one, run } from "@/server/db";
import { HttpError, body, json, logActivity, noContent, policiesOf, route } from "@/server/http";
import { mfaMethods, settleMfa, toSecurityKey, type WebAuthnCredentialRow } from "@/server/mfa";
import { msg } from "@openpassword/core";

type Ctx = RouteContext<"/api/me/mfa/webauthn/[id]">;

function keyOf(userId: string, id: string) {
  const k = one<WebAuthnCredentialRow>("SELECT * FROM webauthn_credentials WHERE id = ? AND user_id = ?", id, userId);
  if (!k) throw new HttpError(404, "not_found", msg("Security key not found"));
  return k;
}

export const PATCH = route<Ctx>(async (req, ctx) => {
  const { id } = await ctx.params;
  const { user } = requireUser(req, { mfaExempt: true });
  keyOf(user.id, id);
  const b = await body<{ name: string }>(req);
  const name = String(b.name ?? "").trim().slice(0, 60);
  if (!name) throw new HttpError(400, "invalid", msg("Enter a name"));
  run("UPDATE webauthn_credentials SET name = ? WHERE id = ?", name, id);
  return json(toSecurityKey(keyOf(user.id, id)));
});

/** Removing a key needs the account password. Removing the last second factor turns two-factor off (unless required). */
export const DELETE = route<Ctx>(async (req, ctx) => {
  const { id } = await ctx.params;
  const { user, account } = requireUser(req, { mfaExempt: true });
  const k = keyOf(user.id, id);
  const b = await body<{ proof?: SrpProof }>(req);
  if (user.auth_method !== "sso") await requireProof(user, b.proof);
  const m = mfaMethods(user);
  if (!m.totp && m.securityKeys <= 1 && policiesOf(account.id).requireTwoFactor) {
    throw new HttpError(403, "policy", msg("Your administrator requires two-factor authentication. Add another security key or an authenticator app first."));
  }
  run("DELETE FROM webauthn_credentials WHERE id = ?", id);
  settleMfa(user.id);
  logActivity(req, account.id, user.id, "mfa.security_key_remove", { type: "user", id: user.id }, { key: k.name });
  return noContent();
});
