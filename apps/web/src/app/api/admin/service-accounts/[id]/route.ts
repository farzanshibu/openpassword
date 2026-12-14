import { requireAdmin } from "@/server/auth";
import { one, run } from "@/server/db";
import { HttpError, logActivity, noContent, route } from "@/server/http";
import { msg } from "@openpassword/core";

export const DELETE = route<RouteContext<"/api/admin/service-accounts/[id]">>(async (req, ctx) => {
  const { id } = await ctx.params;
  const { user, account } = requireAdmin(req);
  if (!one("SELECT 1 FROM users WHERE id = ? AND account_id = ? AND kind = 'service'", id, account.id)) throw new HttpError(404, "not_found", msg("Not found"));
  run("DELETE FROM users WHERE id = ?", id);
  logActivity(req, account.id, user.id, "service_account.delete", { type: "user", id });
  return noContent();
});
