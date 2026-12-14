import { json, route } from "@/server/http";
import { getUser, requireUsersToken } from "@/server/users-api";

/** One person (users:read). */
export const GET = route<RouteContext<"/api/users/[id]">>(async (req, ctx) => {
  const t = requireUsersToken(req, "users:read");
  return json(getUser(t.account_id, (await ctx.params).id));
});
