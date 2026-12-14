import { requireAdmin } from "@/server/auth";
import { run } from "@/server/db";
import { body, json, logActivity, noContent, route } from "@/server/http";
import { assertMayManage, listServiceAccounts, parseExpiry, serviceAccount, serviceAccountDetail } from "@/server/service-accounts";

type Ctx = RouteContext<"/api/admin/service-accounts/[id]">;

/** One service account with its access, sessions, recent activity and item usage. */
export const GET = route<Ctx>(async (req, ctx) => {
  const { id } = await ctx.params;
  const { user, account } = requireAdmin(req);
  return json(serviceAccountDetail(user, account.id, id));
});

/** Changes (or removes) when the token expires. */
export const PATCH = route<Ctx>(async (req, ctx) => {
  const { id } = await ctx.params;
  const { user, account } = requireAdmin(req);
  const sa = serviceAccount(account.id, id);
  assertMayManage(user, sa);
  const b = await body<{ expiresAt: number | null }>(req, 1000);
  const expiresAt = parseExpiry(b.expiresAt);
  run("UPDATE users SET token_expires_at = ? WHERE id = ?", expiresAt, id);
  logActivity(req, account.id, user.id, "service_account.expiry", { type: "user", id }, { name: sa.name, expiresAt });
  return json(listServiceAccounts(account.id, id)[0]);
});

export const DELETE = route<Ctx>(async (req, ctx) => {
  const { id } = await ctx.params;
  const { user, account } = requireAdmin(req);
  const sa = serviceAccount(account.id, id);
  run("DELETE FROM users WHERE id = ?", id);
  logActivity(req, account.id, user.id, "service_account.delete", { type: "user", id }, { name: sa.name });
  return noContent();
});
