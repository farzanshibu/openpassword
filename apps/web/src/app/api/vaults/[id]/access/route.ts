import { hasPermission, type UserRole, type VaultAccessEntry } from "@openpassword/core";
import { requireUser } from "@/server/auth";
import { all, one, run } from "@/server/db";
import { HttpError, body, json, logActivity, noContent, route } from "@/server/http";
import { assertGuestGrant, grantPermissions, otherManagers, rowPermissions, vaultAccess } from "@/server/vaults";
import { needWrappedKey } from "@/server/keys";
import { msg } from "@openpassword/core";

type Ctx = RouteContext<"/api/vaults/[id]/access">;

/** People with direct access and their permissions. Guests can't see who else uses their vault. */
export const GET = route<Ctx>(async (req, ctx) => {
  const { id } = await ctx.params;
  const { user } = requireUser(req);
  vaultAccess(user.id, id, "view_items");
  if (user.role === "guest") throw new HttpError(403, "guest", msg("Guests can't see who else has access"));
  const rows = all<{ user_id: string; name: string; email: string; avatar_color: string; permission: string; permissions: number | null; role: string }>(
    `SELECT a.user_id, a.permission, a.permissions, u.name, u.email, u.avatar_color, u.role FROM vault_access a JOIN users u ON u.id = a.user_id
      WHERE a.vault_id = ? ORDER BY u.name`,
    id,
  );
  return json(
    rows.map<VaultAccessEntry>((r) => {
      const permissions = rowPermissions(r);
      return { userId: r.user_id, name: r.name, email: r.email, avatarColor: r.avatar_color, permission: r.permission as VaultAccessEntry["permission"], permissions, role: r.role as UserRole };
    }),
  );
});

/**
 * Grant (or change) a person's access. The client wraps the vault key with that person's public key. Takes
 * `permissions` (bitmask, see @openpassword/core permissions.ts) or, from older apps, `permission` (view/edit/manage).
 */
export const PUT = route<Ctx>(async (req, ctx) => {
  const { id } = await ctx.params;
  const { user, account } = requireUser(req, { active: true });
  const { vault } = vaultAccess(user.id, id, "manage_vault");
  if (vault.type === "personal") throw new HttpError(400, "personal", msg("Personal vaults can't be shared. Create a new vault to share items."));
  const b = await body<{ userId: string; encVaultKey: string; permission?: string; permissions?: number }>(req, 10_000);
  needWrappedKey(b.encVaultKey, "Invalid grant");
  const { mask, legacy } = grantPermissions(b);
  const target = one<{ id: string; account_id: string; state: string; role: string }>("SELECT id, account_id, state, role FROM users WHERE id = ?", b.userId);
  if (!target || target.account_id !== account.id) throw new HttpError(404, "not_found", msg("Person not found"));
  if (target.role === "provisioner") throw new HttpError(400, "provisioner", msg("The SCIM bridge account can't be given vaults"));
  assertGuestGrant(b.userId, id, mask);
  const current = one<{ permission: string; permissions: number | null }>("SELECT permission, permissions FROM vault_access WHERE vault_id = ? AND user_id = ?", id, b.userId);
  if (current && hasPermission(rowPermissions(current), "manage_vault") && !hasPermission(mask, "manage_vault") && otherManagers(id, b.userId) === 0) {
    throw new HttpError(409, "last_manager", msg("A vault needs at least one person who can manage it."));
  }
  run(
    `INSERT INTO vault_access (vault_id, user_id, enc_vault_key, permission, permissions, granted_at) VALUES (?,?,?,?,?,?)
     ON CONFLICT(vault_id, user_id) DO UPDATE SET permission = excluded.permission, permissions = excluded.permissions, enc_vault_key = excluded.enc_vault_key`,
    id, b.userId, b.encVaultKey, legacy, mask, Date.now(),
  );
  logActivity(req, account.id, user.id, "vault.grant", { type: "vault", id }, { userId: b.userId, permission: legacy, permissions: mask });
  return noContent();
});

export const DELETE = route<Ctx>(async (req, ctx) => {
  const { id } = await ctx.params;
  const { user, account } = requireUser(req);
  const target = new URL(req.url).searchParams.get("userId") ?? "";
  // Anyone can leave a vault; removing others requires Manage vault.
  vaultAccess(user.id, id, target === user.id ? "view_items" : "manage_vault");
  const current = one<{ permission: string; permissions: number | null }>("SELECT permission, permissions FROM vault_access WHERE vault_id = ? AND user_id = ?", id, target);
  if (current && hasPermission(rowPermissions(current), "manage_vault") && otherManagers(id, target) === 0) {
    throw new HttpError(409, "last_manager", msg("A vault needs at least one person who can manage it."));
  }
  run("DELETE FROM vault_access WHERE vault_id = ? AND user_id = ?", id, target);
  logActivity(req, account.id, user.id, "vault.revoke", { type: "vault", id }, { userId: target });
  return noContent();
});
