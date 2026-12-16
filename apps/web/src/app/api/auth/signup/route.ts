import { connection } from "next/server";
import type { SignupRequest } from "@openpassword/core";
import { normalizeEmail, randomAvatarColor, throttle, validateKeyset, validateSrpSetup } from "@/server/auth";
import { one, run, tx } from "@/server/db";
import { HttpError, body, clientIp, json, logActivity, need, newId, route, sha256hex, type UserRow } from "@/server/http";
import { scimJoined, scimUserId } from "@/server/scim";
import { completeSignin } from "@/server/signin";
import { consumeEmailToken, requireSignupsOpen, signupConfig } from "@/server/signup";
import { ssoForAccountId } from "@/server/sso";
import { isWrappedKey } from "@openpassword/core";
import { msg } from "@openpassword/core";

/** What this server allows for new accounts (shown before the sign-up form). */
export const GET = route(async () => {
  await connection(); // depends on the environment and the database at request time, never on the build
  return json(signupConfig());
});

export const POST = route(async (req) => {
  throttle(`signup:${clientIp(req)}`, 20, 3_600_000);
  const b = await body<SignupRequest>(req);
  const email = normalizeEmail(b.user?.email);
  const name = String(need(b.user?.name, "name")).trim().slice(0, 100);
  const keyset = validateKeyset(b.keyset);
  validateSrpSetup(b);
  const vault = b.vault;
  if (!vault?.id || !vault.encAttrs?.ct || !isWrappedKey(vault.encVaultKey)) throw new HttpError(400, "invalid", "Invalid vault");
  if (one("SELECT 1 FROM users WHERE email = ?", email)) {
    throw new HttpError(409, "exists", msg("An account with this email address already exists. Sign in instead."));
  }

  if (!b.inviteToken) requireSignupsOpen();
  const now = Date.now();
  let userId = newId();
  let inviteId: string | null = null;
  const { accountId, role, state } = tx(() => {
    let accountId: string;
    let role = "owner";
    let state = "active";
    if (b.inviteToken) {
      const inv = one<{ id: string; account_id: string; email: string; role: string; accepted_at: number | null }>(
        "SELECT * FROM invitations WHERE token_hash = ?",
        sha256hex(b.inviteToken),
      );
      if (!inv || inv.accepted_at) throw new HttpError(410, "invite_used", msg("This invitation is no longer valid"));
      if (inv.email !== email) throw new HttpError(400, "invite_email", msg("Use the email address the invitation was sent to"));
      const sso = ssoForAccountId(inv.account_id);
      if (sso.enabled && sso.enforce) throw new HttpError(400, "sso_required", msg("Your team signs in with single sign-on. Use “Continue with SSO”."));
      accountId = inv.account_id;
      role = inv.role;
      state = "invited"; // waits for an administrator to confirm (and share vault keys)
      run("UPDATE invitations SET accepted_at = ? WHERE id = ?", now, inv.id);
      inviteId = inv.id;
      userId = scimUserId(inv.id, userId); // SCIM ids stay the same when the invitation turns into a person
    } else {
      if (signupConfig().emailVerification) consumeEmailToken(email, b.emailToken);
      accountId = newId();
      const type = b.account?.type === "business" || b.account?.type === "family" ? b.account.type : "individual";
      const accName = String(b.account?.name || name).trim().slice(0, 100);
      const domain = accName.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "").slice(0, 40) || "account";
      run("INSERT INTO accounts (id, name, type, domain, created_at) VALUES (?,?,?,?,?)", accountId, accName, type, domain, now);
      for (const [gname, desc] of [
        ["Owners", "Owners can manage people, vaults and every setting in the account."],
        ["Administrators", "Administrators can manage people, groups and vault access."],
        ["Team Members", "Everyone in the account."],
      ]) {
        run("INSERT INTO groups_ (id, account_id, name, description, builtin, created_at) VALUES (?,?,?,?,1,?)", newId(), accountId, gname, desc, now);
      }
    }
    run(
      `INSERT INTO users (id, account_id, email, name, avatar_color, role, state, auth_method, salt, iterations, srp_verifier, keyset, created_at)
       VALUES (?,?,?,?,?,?,?,'password',?,?,?,?,?)`,
      userId, accountId, email, name, randomAvatarColor(), role, state, b.salt, b.iterations, b.verifier.toLowerCase(), JSON.stringify(keyset), now,
    );
    if (inviteId) scimJoined(inviteId, userId);
    const builtin = role === "owner" ? "Owners" : role === "admin" ? "Administrators" : null;
    // Guests use one shared vault: no Personal vault and not in Team Members.
    for (const gname of [...(role === "guest" ? [] : ["Team Members"]), ...(builtin ? [builtin] : [])]) {
      const grp = one<{ id: string }>("SELECT id FROM groups_ WHERE account_id = ? AND name = ? AND builtin = 1", accountId, gname);
      if (grp) run("INSERT INTO group_members (group_id, user_id) VALUES (?,?) ON CONFLICT DO NOTHING", grp.id, userId);
    }
    if (role !== "guest") {
      run(
        "INSERT INTO vaults (id, account_id, type, enc_attrs, created_by, created_at, updated_at) VALUES (?,?,?,?,?,?,?)",
        vault.id, accountId, "personal", JSON.stringify(vault.encAttrs), userId, now, now,
      );
      run("INSERT INTO vault_access (vault_id, user_id, enc_vault_key, permission, permissions, granted_at) VALUES (?,?,?,?,?,?)", vault.id, userId, vault.encVaultKey, "manage", 4095, now);
    }
    return { accountId, role, state };
  });

  logActivity(req, accountId, userId, b.inviteToken ? "member.join" : "account.create", { type: "user", id: userId }, { email, role, state });
  return completeSignin(req, one<UserRow>("SELECT * FROM users WHERE id = ?", userId)!, b.deviceName);
});
