import { requireAdmin } from "@/server/auth";
import { run } from "@/server/db";
import { logActivity, noContent, route } from "@/server/http";

export const DELETE = route<RouteContext<"/api/admin/invitations/[id]">>(async (req, ctx) => {
  const { id } = await ctx.params;
  const { user, account } = requireAdmin(req);
  run("DELETE FROM invitations WHERE id = ? AND account_id = ? AND accepted_at IS NULL", id, account.id);
  logActivity(req, account.id, user.id, "member.invite_revoke", { type: "invitation", id });
  return noContent();
});
