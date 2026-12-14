import { requireAdmin } from "@/server/auth";
import { endSessions } from "@/server/credentials";
import { one } from "@/server/db";
import { HttpError, logActivity, noContent, route } from "@/server/http";
import { resetMfa } from "@/server/mfa";
import { msg } from "@openpassword/core";

/** Turn off someone's two-factor authentication (e.g. they lost their phone, security keys and recovery codes). */
export const DELETE = route<RouteContext<"/api/admin/members/[id]/mfa">>(async (req, ctx) => {
  const { id } = await ctx.params;
  const { user: me, account } = requireAdmin(req);
  const u = one<{ role: string }>("SELECT role FROM users WHERE id = ? AND account_id = ?", id, account.id);
  if (!u) throw new HttpError(404, "not_found", msg("Person not found"));
  if (u.role === "owner" && me.role !== "owner") throw new HttpError(403, "forbidden", msg("Only owners can reset an owner's two-factor authentication"));
  // everything two-factor: app secret, security keys, recovery codes, and the app's replay counter
  resetMfa(id);
  endSessions("user_id = ?", [id], "two_factor_reset");
  logActivity(req, account.id, me.id, "mfa.reset", { type: "user", id });
  return noContent();
});
