import { requireAdmin } from "@/server/auth";
import { one, run } from "@/server/db";
import { HttpError, logActivity, noContent, route } from "@/server/http";

/** Revoke a SCIM token: the identity provider's next request is refused. */
export const DELETE = route<{ params: Promise<{ id: string }> }>(async (req, ctx) => {
  const { id } = await ctx.params;
  const { user, account } = requireAdmin(req);
  if (!one("SELECT 1 FROM scim_tokens WHERE id = ? AND account_id = ?", id, account.id)) throw new HttpError(404, "not_found", "Not found");
  run("UPDATE scim_tokens SET revoked_at = COALESCE(revoked_at, ?) WHERE id = ?", Date.now(), id);
  logActivity(req, account.id, user.id, "scim.token_revoke", { type: "scim_token", id });
  return noContent();
});
