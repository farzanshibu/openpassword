import { requireAdmin } from "@/server/auth";
import { one, run } from "@/server/db";
import { HttpError, body, json, logActivity, route } from "@/server/http";
import { msg } from "@openpassword/core";

const read = (id: string) => {
  const r = one<{ integrations: string }>("SELECT integrations FROM accounts WHERE id = ?", id);
  const v = r ? JSON.parse(r.integrations) : {};
  return { webhookUrl: v.webhookUrl ?? "", webhookEvents: v.webhookEvents ?? [] };
};

export const GET = route(async (req) => json(read(requireAdmin(req).account.id)));

export const PUT = route(async (req) => {
  const { user, account } = requireAdmin(req);
  const b = await body<{ webhookUrl: string; webhookEvents: string[] }>(req);
  const url = String(b.webhookUrl ?? "").trim();
  if (url && !/^https?:\/\/[^\s]+$/i.test(url)) throw new HttpError(400, "invalid", msg("Enter a valid webhook URL"));
  const events = Array.isArray(b.webhookEvents) ? b.webhookEvents.map(String).slice(0, 50) : [];
  run("UPDATE accounts SET integrations = ? WHERE id = ?", JSON.stringify({ webhookUrl: url, webhookEvents: events }), account.id);
  logActivity(req, account.id, user.id, "integration.update", { type: "account", id: account.id }, { webhook: Boolean(url) });
  return json(read(account.id));
});
