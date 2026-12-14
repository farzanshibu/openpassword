import type { SrpProof } from "@openpassword/core";
import { clearCookie, mfaSetupRequired, requireProof, requireUser } from "@/server/auth";
import { all, one, run, tx } from "@/server/db";
import { HttpError, body, json, logActivity, noContent, policiesOf, route, toAccount, type UserRow } from "@/server/http";
import { duoRequired } from "@/server/duo";
import { mfaMethods } from "@/server/mfa";
import { storageUsage } from "@/server/quota";
import { removeBlobs } from "@/server/storage";
import { ssoOf } from "@/server/sso";
import { isTravelManaged, requireFreshSignin, toUserWithTravel, type FreshSignin } from "@/server/travel";
import { msg } from "@openpassword/core";

export const GET = route(async (req) => {
  const { user, account } = requireUser(req, { mfaExempt: true });
  const sso = ssoOf(account);
  return json({
    user: toUserWithTravel(user),
    account: toAccount(account),
    keyset: JSON.parse(user.keyset),
    policies: policiesOf(account.id),
    mfaSetupRequired: mfaSetupRequired(user, account),
    // second factors set up (authenticator app, security keys)
    mfa: { ...mfaMethods(user), ...(duoRequired(user) ? { duo: true } : {}) },
    recoveryPublicKey: account.recovery_public_key ? JSON.parse(account.recovery_public_key) : null,
    sso: { enabled: sso.enabled, buttonLabel: sso.buttonLabel },
    // attachment storage of the whole account, in bytes (limit null = unlimited)
    storage: storageUsage(account.id),
  });
});

export const PATCH = route(async (req) => {
  const c = requireUser(req, { mfaExempt: true });
  const { user, account } = c;
  const b = await body<{ name?: string; avatarColor?: string; travelMode?: boolean } & FreshSignin>(req);
  // Travel Mode first: turning it off can fail (fresh sign-in), and then nothing else in the request applies.
  if (typeof b.travelMode === "boolean" && b.travelMode !== !!user.travel_mode) {
    // In family and team accounts, owners and administrators turn Travel Mode on for people.
    if (account.type !== "individual" && user.role !== "owner" && user.role !== "admin") {
      throw new HttpError(403, "forbidden", msg("Ask an owner or administrator to turn Travel Mode on or off for you."));
    }
    if (!b.travelMode) {
      if (isTravelManaged(user)) throw new HttpError(403, "travel_managed", msg("An administrator turned on Travel Mode for you. Ask another owner or administrator to turn it off."));
      await requireFreshSignin(req, c, b);
    }
    run("UPDATE users SET travel_mode = ?, travel_managed = 0 WHERE id = ?", b.travelMode ? 1 : 0, user.id);
    logActivity(req, account.id, user.id, b.travelMode ? "travel.on" : "travel.off", { type: "user", id: user.id });
  }
  if (b.name !== undefined) run("UPDATE users SET name = ? WHERE id = ?", String(b.name).trim().slice(0, 100) || user.name, user.id);
  if (b.avatarColor && /^#[0-9a-f]{6}$/i.test(b.avatarColor)) run("UPDATE users SET avatar_color = ? WHERE id = ?", b.avatarColor, user.id);
  logActivity(req, account.id, user.id, "user.update", { type: "user", id: user.id });
  return json(toUserWithTravel(one<UserRow>("SELECT * FROM users WHERE id = ?", user.id)!));
});

/** Delete my account (requires a fresh SRP proof). Owners of accounts with other members must hand over first. */
export const DELETE = route(async (req) => {
  const { user, account } = requireUser(req, { mfaExempt: true });
  const b = await body<{ proof?: SrpProof }>(req);
  if (user.auth_method !== "sso") await requireProof(user, b.proof);
  const others = one<{ n: number }>("SELECT COUNT(*) n FROM users WHERE account_id = ? AND id != ? AND kind = 'person'", account.id, user.id)!.n;
  if (user.role === "owner" && others > 0) {
    const owners = one<{ n: number }>("SELECT COUNT(*) n FROM users WHERE account_id = ? AND role = 'owner' AND state = 'active'", account.id)!.n;
    if (owners < 2) throw new HttpError(409, "last_owner", msg("Make someone else an owner before deleting your account."));
  }
  const files = all<{ id: string }>(`SELECT f.id FROM files f JOIN vaults v ON v.id = f.vault_id WHERE v.type = 'personal' AND v.created_by = ?`, user.id);
  tx(() => {
    run("DELETE FROM items WHERE vault_id IN (SELECT id FROM vaults WHERE type = 'personal' AND created_by = ?)", user.id);
    run("DELETE FROM vaults WHERE type = 'personal' AND created_by = ?", user.id);
    run("DELETE FROM users WHERE id = ?", user.id);
    if (others === 0) run("DELETE FROM accounts WHERE id = ?", account.id);
  });
  removeBlobs(files.map((f) => f.id));
  if (others > 0) logActivity(req, account.id, null, "member.delete", { type: "user", id: user.id }, { email: user.email });
  return noContent({ "set-cookie": clearCookie });
});
