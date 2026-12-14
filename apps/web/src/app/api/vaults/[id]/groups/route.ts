import type { GroupAccessEntry } from "@openpassword/core";
import { requireUser } from "@/server/auth";
import { all, one, run } from "@/server/db";
import { HttpError, body, json, logActivity, noContent, route } from "@/server/http";
import { grantPermissions, rowPermissions, vaultAccess } from "@/server/vaults";
import { needWrappedKey } from "@/server/keys";
import { msg } from "@openpassword/core";

type Ctx = RouteContext<"/api/vaults/[id]/groups">;

export const GET = route<Ctx>(async (req, ctx) => {
  const { id } = await ctx.params;
  const { user } = requireUser(req);
  vaultAccess(user.id, id, "view_items");
  if (user.role === "guest") throw new HttpError(403, "guest", msg("Guests can't see who else has access"));
  const rows = all<{ group_id: string; name: string; permission: string; permissions: number | null; members: number }>(
    `SELECT vga.group_id, vga.permission, vga.permissions, g.name, (SELECT COUNT(*) FROM group_members gm WHERE gm.group_id = g.id) members
       FROM vault_group_access vga JOIN groups_ g ON g.id = vga.group_id WHERE vga.vault_id = ? ORDER BY g.name`,
    id,
  );
  return json(
    rows.map<GroupAccessEntry>((r) => ({ groupId: r.group_id, name: r.name, permission: r.permission as GroupAccessEntry["permission"], permissions: rowPermissions(r), memberCount: r.members })),
  );
});

/** Give a group access: the client wraps the vault key with the group's public key. `permissions` as for people. */
export const PUT = route<Ctx>(async (req, ctx) => {
  const { id } = await ctx.params;
  const { user, account } = requireUser(req, { active: true });
  const { vault } = vaultAccess(user.id, id, "manage_vault");
  if (vault.type === "personal") throw new HttpError(400, "personal", msg("Personal vaults can't be shared"));
  const b = await body<{ groupId: string; encVaultKey: string; permission?: string; permissions?: number }>(req, 10_000);
  needWrappedKey(b.encVaultKey, "Invalid grant");
  const { mask, legacy } = grantPermissions(b);
  const g = one<{ id: string; public_key: string | null }>("SELECT id, public_key FROM groups_ WHERE id = ? AND account_id = ?", b.groupId, account.id);
  if (!g?.public_key) throw new HttpError(404, "not_found", msg("Group not found or not set up for vault access"));
  run(
    `INSERT INTO vault_group_access (vault_id, group_id, enc_vault_key, permission, permissions, granted_at) VALUES (?,?,?,?,?,?)
     ON CONFLICT(vault_id, group_id) DO UPDATE SET permission = excluded.permission, permissions = excluded.permissions, enc_vault_key = excluded.enc_vault_key`,
    id, b.groupId, b.encVaultKey, legacy, mask, Date.now(),
  );
  logActivity(req, account.id, user.id, "vault.grant_group", { type: "vault", id }, { groupId: b.groupId, permission: legacy, permissions: mask });
  return noContent();
});

export const DELETE = route<Ctx>(async (req, ctx) => {
  const { id } = await ctx.params;
  const { user, account } = requireUser(req);
  vaultAccess(user.id, id, "manage_vault");
  const groupId = new URL(req.url).searchParams.get("groupId") ?? "";
  run("DELETE FROM vault_group_access WHERE vault_id = ? AND group_id = ?", id, groupId);
  logActivity(req, account.id, user.id, "vault.revoke_group", { type: "vault", id }, { groupId });
  return noContent();
});
