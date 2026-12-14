import { adminLinkContext } from "@/server/device-link-admin";
import { confirmLink } from "@/server/device-link";
import { body, noContent, route } from "@/server/http";

export const POST = route<RouteContext<"/api/admin/members/[id]/devices/[deviceId]/link/confirm">>(async (req, c) => {
  const { id, deviceId } = await c.params;
  const { ctx, device } = adminLinkContext(req, id, deviceId);
  const b = await body<{ round: number; final: unknown }>(req, 20_000);
  confirmLink(req, device, { user: ctx.user, sessionId: ctx.sessionId }, b.round, b.final);
  return noContent();
});
