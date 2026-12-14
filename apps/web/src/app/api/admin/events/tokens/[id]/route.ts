import { requireAdmin } from "@/server/auth";
import { one, run } from "@/server/db";
import { HttpError, logActivity, noContent, route } from "@/server/http";
import { msg } from "@openpassword/core";

/** Revoke a token: it stops working at once (kept in the list, marked revoked). */
export const DELETE = route<RouteContext<"/api/admin/events/tokens/[id]">>(async (req, ctx) => {
  const { id } = await ctx.params;
  const { user, account } = requireAdmin(req);
  const t = one<{ name: string; revoked_at: number | null }>("SELECT name, revoked_at FROM event_tokens WHERE id = ? AND account_id = ?", id, account.id);
  if (!t) throw new HttpError(404, "not_found", msg("Token not found"));
  if (!t.revoked_at) {
    run("UPDATE event_tokens SET revoked_at = ? WHERE id = ?", Date.now(), id);
    logActivity(req, account.id, user.id, "events.token_revoke", { type: "event_token", id }, { name: t.name });
  }
  return noContent();
});
