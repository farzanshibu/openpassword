import { json, route } from "@/server/http";
import { listUsers, requireUsersToken } from "@/server/users-api";

/**
 * Users API: the people of the account, `{ items, cursor, has_more }`. `Authorization: Bearer opwev_…` with the
 * users:read scope. ?email= &state= &role= &limit= &cursor=. See docs/users-api.md.
 */
export const GET = route(async (req) => {
  const t = requireUsersToken(req, "users:read");
  return json(listUsers(t.account_id, new URL(req.url)));
});
