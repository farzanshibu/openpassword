import { adminLinkContext } from "@/server/device-link-admin";
import { failLink } from "@/server/device-link";
import { body, json, route } from "@/server/http";

export const POST = route<RouteContext<"/api/admin/members/[id]/devices/[deviceId]/link/fail">>(async (req, c) => {
  const { id, deviceId } = await c.params;
  const { ctx, device } = adminLinkContext(req, id, deviceId);
  const b = await body<{ round: number }>(req);
  return json(failLink(req, device, { user: ctx.user, sessionId: ctx.sessionId }, b.round));
});
