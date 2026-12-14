import { requireAdmin } from "@/server/auth";
import { all, one } from "@/server/db";
import { HttpError, json, route } from "@/server/http";
import { rowPermissions } from "@/server/vaults";
import { msg } from "@openpassword/core";

export const GET = route<RouteContext<"/api/admin/members/[id]/vaults">>(async (req, ctx) => {
  const { id } = await ctx.params;
  const { account } = requireAdmin(req);
  if (!one("SELECT 1 FROM users WHERE id = ? AND account_id = ?", id, account.id)) throw new HttpError(404, "not_found", msg("Person not found"));
  const rows = all<{ vaultId: string; permission: string; permissions: number | null }>("SELECT vault_id vaultId, permission, permissions FROM vault_access WHERE user_id = ?", id);
  return json(rows.map((r) => ({ vaultId: r.vaultId, permission: r.permission, permissions: rowPermissions(r) })));
});
