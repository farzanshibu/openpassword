import { requireAdmin } from "@/server/auth";
import { one, run } from "@/server/db";
import { body, json, logActivity, route, toAccount, type AccountRow } from "@/server/http";

export const PATCH = route(async (req) => {
  const { user, account } = requireAdmin(req);
  const b = await body<{ name?: string }>(req);
  if (b.name?.trim()) run("UPDATE accounts SET name = ? WHERE id = ?", b.name.trim().slice(0, 100), account.id);
  logActivity(req, account.id, user.id, "account.update", { type: "account", id: account.id });
  return json(toAccount(one<AccountRow>("SELECT * FROM accounts WHERE id = ?", account.id)!));
});
