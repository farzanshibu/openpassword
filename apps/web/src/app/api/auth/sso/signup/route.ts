import crypto from "node:crypto";
import type { EncBlob, Keyset } from "@openpassword/core";
import { deviceLabel, randomAvatarColor, validateKeyset } from "@/server/auth";
import { one, run, tx } from "@/server/db";
import { HttpError, body, logActivity, newId, route, sha256hex, type UserRow } from "@/server/http";
import { scimJoined, scimUserId } from "@/server/scim";
import { completeSignin } from "@/server/signin";
import { SSO_SIGNUP_COOKIE, openCookie, readCookie } from "@/server/sso";
import { isWrappedKey } from "@openpassword/core";
import { msg } from "@openpassword/core";

/**
 * Completes an SSO sign-up. There's no account password: the account key is wrapped by a key that
 * stays on this device (and, for admin-assisted device approval, by the account recovery key).
 */
export const POST = route(async (req) => {
  const p = openCookie<{ email: string; accountId: string; inviteToken?: string; name: string }>(readCookie(req, SSO_SIGNUP_COOKIE));
  if (!p?.inviteToken) throw new HttpError(401, "expired", msg("Your single sign-on session expired. Start again from your invitation."));
  const b = await body<{ keyset: Keyset; vault: { id: string; encAttrs: EncBlob; encVaultKey: string }; device: { name: string; encSymKey: EncBlob }; recoveryEncSymKey: string | null }>(req);
  const keyset = validateKeyset(b.keyset);
  if (!b.vault?.id || !b.vault.encAttrs?.ct || !isWrappedKey(b.vault.encVaultKey) || (b.recoveryEncSymKey != null && !isWrappedKey(b.recoveryEncSymKey)) || !b.device?.encSymKey?.ct) throw new HttpError(400, "invalid", msg("Invalid request"));
  if (one("SELECT 1 FROM users WHERE email = ?", p.email)) throw new HttpError(409, "exists", msg("You already have an account. Sign in instead."));
  const now = Date.now();
  let userId = newId();
  const deviceId = newId();
  const role = tx(() => {
    const inv = one<{ id: string; role: string; accepted_at: number | null; email: string }>("SELECT * FROM invitations WHERE token_hash = ?", sha256hex(p.inviteToken!));
    if (!inv || inv.accepted_at || inv.email !== p.email) throw new HttpError(410, "invite_used", msg("This invitation is no longer valid"));
    run("UPDATE invitations SET accepted_at = ? WHERE id = ?", now, inv.id);
    userId = scimUserId(inv.id, userId);
    run(
      `INSERT INTO users (id, account_id, email, name, avatar_color, role, state, auth_method, salt, iterations, srp_verifier, keyset, recovery_enc_sym_key, created_at)
       VALUES (?,?,?,?,?,?,'invited','sso',?,0,NULL,?,?,?)`,
      userId, p.accountId, p.email, p.name.slice(0, 100), randomAvatarColor(), inv.role, crypto.randomBytes(16).toString("base64"), JSON.stringify(keyset), b.recoveryEncSymKey ?? null, now,
    );
    scimJoined(inv.id, userId);
    const tm = one<{ id: string }>("SELECT id FROM groups_ WHERE account_id = ? AND name = 'Team Members' AND builtin = 1", p.accountId);
    // Guests use one shared vault: no Personal vault and not in Team Members.
    if (tm && inv.role !== "guest") run("INSERT INTO group_members (group_id, user_id) VALUES (?,?) ON CONFLICT DO NOTHING", tm.id, userId);
    if (inv.role !== "guest") {
      run("INSERT INTO vaults (id, account_id, type, enc_attrs, created_by, created_at, updated_at) VALUES (?,?,?,?,?,?,?)", b.vault.id, p.accountId, "personal", JSON.stringify(b.vault.encAttrs), userId, now, now);
      run("INSERT INTO vault_access (vault_id, user_id, enc_vault_key, permission, permissions, granted_at) VALUES (?,?,?,?,?,?)", b.vault.id, userId, b.vault.encVaultKey, "manage", 4095, now);
    }
    run(
      "INSERT INTO devices (id, user_id, name, enc_sym_key, state, created_at, last_used_at) VALUES (?,?,?,?,'trusted',?,?)",
      deviceId, userId, deviceLabel(req, b.device.name), JSON.stringify(b.device.encSymKey), now, now,
    );
    return inv.role;
  });
  logActivity(req, p.accountId, userId, "member.join", { type: "user", id: userId }, { email: p.email, role, method: "sso" });
  const res = completeSignin(req, one<UserRow>("SELECT * FROM users WHERE id = ?", userId)!, deviceLabel(req, b.device.name), { deviceId }, deviceId);
  res.headers.append("set-cookie", `${SSO_SIGNUP_COOKIE}=; Path=/; Max-Age=0`);
  return res;
});
