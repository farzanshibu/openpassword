import { adminLinkContext } from "@/server/device-link-admin";
import { abandonLink, linkOf, startLink, toRound } from "@/server/device-link";
import { HttpError, body, json, noContent, route } from "@/server/http";
import { msg } from "@openpassword/core";

type Ctx = RouteContext<"/api/admin/members/[id]/devices/[deviceId]/link">;

/** Admin (with the recovery key): start a round. */
export const POST = route<Ctx>(async (req, c) => {
  const { id, deviceId } = await c.params;
  const { ctx, device } = adminLinkContext(req, id, deviceId);
  const b = await body<{ a: unknown }>(req, 10_000);
  return json(startLink(req, device, { kind: "admin", user: ctx.user, sessionId: ctx.sessionId }, b.a));
});

export const GET = route<Ctx>(async (req, c) => {
  const { id, deviceId } = await c.params;
  adminLinkContext(req, id, deviceId);
  const r = toRound(linkOf(deviceId));
  if (!r) throw new HttpError(404, "not_found", msg("No approval in progress for that device"));
  return json(r);
});

export const DELETE = route<Ctx>(async (req, c) => {
  const { id, deviceId } = await c.params;
  const { ctx, device } = adminLinkContext(req, id, deviceId);
  abandonLink(device, ctx.sessionId);
  return noContent();
});
