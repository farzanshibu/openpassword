import { requireAdmin, throttle } from "@/server/auth";
import { duoHealthCheck, duoOf } from "@/server/duo";
import { json, route } from "@/server/http";

/** Duo's health check with the saved settings. */
export const POST = route(async (req) => {
  const { user, account } = requireAdmin(req);
  throttle(`duo-test:${user.id}`, 10);
  await duoHealthCheck(duoOf(account.id));
  return json({ ok: true });
});
