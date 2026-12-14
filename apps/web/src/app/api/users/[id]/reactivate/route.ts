import { json, route } from "@/server/http";
import { requireUsersToken, setSuspended } from "@/server/users-api";

/** Lift a suspension (users:write). Never owners; see docs/users-api.md. */
export const POST = route<RouteContext<"/api/users/[id]/reactivate">>(async (req, ctx) => {
  const t = requireUsersToken(req, "users:write");
  return json(setSuspended(req, t, (await ctx.params).id, false));
});
