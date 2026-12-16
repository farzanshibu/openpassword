import type { VaultPermission } from "@openpassword/core";
import { requireAdminOrProvisioner } from "@/server/auth";
import { one, run, tx } from "@/server/db";
import { HttpError, body, json, logActivity, route, toUser, type UserRow } from "@/server/http";
import { provisionerConfirm } from "@/server/scim";
import { grantPermissions, vaultAccess } from "@/server/vaults";
import { needWrappedKey } from "@/server/keys";
import { isWrappedKey } from "@openpassword/core";
import { msg } from "@openpassword/core";

/**
 * Confirm a person who accepted an invitation. The admin's client wraps the keys of the vaults the
 * person should get (e.g. the Everyone vault) with the person's public key and sends them here, each grant with
 * `permissions` (bitmask) or, from older apps, `permission`. Guests get at most one vault and no groups.
 */
export const POST = route<RouteContext<"/api/admin/members/[id]/confirm">>(async (req, ctx) => {
  const { id } = await ctx.params;
  const { user: me, account, provisioner } = requireAdminOrProvisioner(req);
  if (provisioner) {
    provisionerConfirm(req, account.id, me.id, id, await body(req));
    return json(toUser(one<UserRow>("SELECT * FROM users WHERE id = ?", id)!));
  }
  const u = one<UserRow>("SELECT * FROM users WHERE id = ? AND account_id = ?", id, account.id);
  if (!u) throw new HttpError(404, "not_found", msg("Person not found"));
  if (u.state !== "invited") throw new HttpError(409, "not_pending", msg("This person is already confirmed"));
  const b = await body<{ grants: { vaultId: string; encVaultKey: string; permission?: VaultPermission; permissions?: number }[]; groupKeys?: { groupId: string; encGroupKey: string }[] }>(req);
  const guest = u.role === "guest";
  if (guest && ((b.grants ?? []).length > 1 || (b.groupKeys ?? []).length > 0)) {
    throw new HttpError(400, "guest_single_vault", msg("Guests get access to one vault and can't be in groups."));
  }
  const now = Date.now();
  tx(() => {
    for (const g of b.grants ?? []) {
      needWrappedKey(g.encVaultKey, "Invalid grant");
      const { mask, legacy } = grantPermissions(g);
      if (guest && mask & 2048) throw new HttpError(400, "guest_manage", msg("Guests can't manage vaults."));
      const { vault } = vaultAccess(me.id, g.vaultId, "manage_vault");
      // Same rule as PUT /api/vaults/[id]/access: Personal vaults are never shared.
      if (vault.type === "personal") throw new HttpError(400, "personal", msg("Personal vaults can't be shared"));
      run(
        `INSERT INTO vault_access (vault_id, user_id, enc_vault_key, permission, permissions, granted_at) VALUES (?,?,?,?,?,?)
         ON CONFLICT(vault_id, user_id) DO UPDATE SET enc_vault_key = excluded.enc_vault_key, permission = excluded.permission, permissions = excluded.permissions`,
        g.vaultId, id, g.encVaultKey, legacy, mask, now,
      );
    }
    for (const gk of b.groupKeys ?? []) {
      if (!isWrappedKey(gk.encGroupKey) || !one("SELECT 1 FROM groups_ WHERE id = ? AND account_id = ?", gk.groupId, account.id)) throw new HttpError(400, "invalid", "Invalid group key");
      run("INSERT INTO group_members (group_id, user_id) VALUES (?,?) ON CONFLICT DO NOTHING", gk.groupId, id);
      run("INSERT INTO group_keys (group_id, user_id, enc_group_key) VALUES (?,?,?) ON CONFLICT(group_id, user_id) DO UPDATE SET enc_group_key = excluded.enc_group_key", gk.groupId, id, gk.encGroupKey);
    }
    // memberships SCIM asked for that the administrator's client has just satisfied
    run("DELETE FROM pending_memberships WHERE user_id = ? AND group_id IN (SELECT group_id FROM group_members WHERE user_id = ?)", id, id);
    run("UPDATE users SET state = 'active' WHERE id = ?", id);
  });
  logActivity(req, account.id, me.id, "member.confirm", { type: "user", id }, { vaults: (b.grants ?? []).length });
  return json(toUser(one<UserRow>("SELECT * FROM users WHERE id = ?", id)!));
});
