import { requireAdmin } from "@/server/auth";
import { recentActivity } from "@/server/admin";
import { json, route } from "@/server/http";

export const GET = route(async (req) => {
  const { account } = requireAdmin(req);
  const p = new URL(req.url).searchParams;
  return json(
    recentActivity(account.id, {
      before: Number(p.get("before")) || undefined,
      limit: Number(p.get("limit")) || 50,
      action: p.get("action") || undefined,
      userId: p.get("userId") || undefined,
    }),
  );
});
