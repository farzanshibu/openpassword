import { json, route } from "@/server/http";
import { requireUsersToken, setSuspended } from "@/server/users-api";

/** Suspend a person and end their sessions (users:write). Never owners; see docs/users-api.md. */
export const POST = route<RouteContext<"/api/users/[id]/suspend">>(async (req, ctx) => {
  const t = requireUsersToken(req, "users:write");
  return json(setSuspended(req, t, (await ctx.params).id, true));
});
