import { requireAdmin, throttle } from "@/server/auth";
import { body, json, logActivity, route } from "@/server/http";
import { listServiceAccounts, rotateWithNewKeys, serviceAccount } from "@/server/service-accounts";
import type { ServiceAccountRotation } from "@/lib/service-account-types";

/**
 * Replaces a service account's token: new keys made in the administrator's browser, with every vault and group key
 * the account holds wrapped to them. The old token and its sessions stop working with this request.
 */
export const POST = route<RouteContext<"/api/admin/service-accounts/[id]/rotate">>(async (req, ctx) => {
  const { id } = await ctx.params;
  const { user, account } = requireAdmin(req);
  throttle(`sa-rotate:${user.id}`, 30, 3600_000);
  const b = await body<ServiceAccountRotation>(req, 2_000_000);
  const done = rotateWithNewKeys(user, account.id, id, b);
  logActivity(req, account.id, user.id, "service_account.rotate", { type: "user", id }, { name: serviceAccount(account.id, id).name, ...done });
  return json(listServiceAccounts(account.id, id)[0]);
});
