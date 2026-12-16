import { requireAdmin, requireAdminOrProvisioner } from "@/server/auth";
import { groupInfo, isManager, putGroupKeys, type GroupRow } from "@/server/admin";
import { all, one, run, tx } from "@/server/db";
import { HttpError, body, json, logActivity, noContent, route } from "@/server/http";
import { provisionerMemberships } from "@/server/scim";
import { assertNoGuests } from "@/server/vaults";
import { msg } from "@openpassword/core";

type Ctx = RouteContext<"/api/admin/groups/[id]">;

function group(accountId: string, id: string) {
  const g = one<GroupRow>("SELECT * FROM groups_ WHERE id = ? AND account_id = ?", id, accountId);
  if (!g) throw new HttpError(404, "not_found", msg("Group not found"));
  return g;
}

/**
 * Rename, describe, or change members. New members must come with the group key wrapped to them
 * (`keys`); removed members lose the key unless they're an owner or administrator.
 */
export const PATCH = route<Ctx>(async (req, ctx) => {
  const { id } = await ctx.params;
  const { user, account, provisioner } = requireAdminOrProvisioner(req);
  const g = group(account.id, id);
  const b = await body<{ name?: string; description?: string; memberIds?: string[]; keys?: { userId: string; encGroupKey: string }[] }>(req, 2_000_000);
  if (provisioner) {
    if (b.name !== undefined || b.description !== undefined || b.memberIds !== undefined) throw new HttpError(403, "forbidden", msg("The bridge can only hand out group keys"));
    provisionerMemberships(req, account.id, user.id, id, b.keys ?? []);
    return json(groupInfo(group(account.id, id), user.id));
  }
  if (g.builtin && (b.name || b.memberIds)) throw new HttpError(400, "builtin", msg("Built-in groups are managed automatically from each person's role"));
  tx(() => {
    if (b.name) run("UPDATE groups_ SET name = ? WHERE id = ?", b.name.trim().slice(0, 80), id);
    if (b.description !== undefined) run("UPDATE groups_ SET description = ? WHERE id = ?", String(b.description).slice(0, 500), id);
    putGroupKeys(account.id, id, b.keys);
    if (b.memberIds) {
      assertNoGuests(account.id, b.memberIds.filter((uid) => !one("SELECT 1 FROM group_members WHERE group_id = ? AND user_id = ?", id, uid)));
      const before = new Set(all<{ user_id: string }>("SELECT user_id FROM group_members WHERE group_id = ?", id).map((r) => r.user_id));
      run("DELETE FROM group_members WHERE group_id = ?", id);
      for (const uid of b.memberIds) {
        if (!one("SELECT 1 FROM users WHERE id = ? AND account_id = ? AND role != 'provisioner'", uid, account.id)) continue;
        if (g.public_key && !before.has(uid) && !one("SELECT 1 FROM group_keys WHERE group_id = ? AND user_id = ?", id, uid)) {
          throw new HttpError(400, "key_required", msg("New members need the group key. Reload and try again."));
        }
        run("INSERT INTO group_members VALUES (?, ?) ON CONFLICT DO NOTHING", id, uid);
        run("DELETE FROM pending_memberships WHERE group_id = ? AND user_id = ?", id, uid);
      }
      for (const uid of before) {
        if (b.memberIds.includes(uid)) continue;
        const role = one<{ role: string }>("SELECT role FROM users WHERE id = ?", uid)?.role ?? "";
        if (!isManager(role)) run("DELETE FROM group_keys WHERE group_id = ? AND user_id = ?", id, uid);
      }
    }
  });
  logActivity(req, account.id, user.id, "group.update", { type: "group", id });
  return json(groupInfo(group(account.id, id), user.id));
});

export const DELETE = route<Ctx>(async (req, ctx) => {
  const { id } = await ctx.params;
  const { user, account } = requireAdmin(req);
  if (group(account.id, id).builtin) throw new HttpError(400, "builtin", msg("Built-in groups can't be deleted"));
  run("DELETE FROM groups_ WHERE id = ?", id);
  logActivity(req, account.id, user.id, "group.delete", { type: "group", id });
  return noContent();
});
