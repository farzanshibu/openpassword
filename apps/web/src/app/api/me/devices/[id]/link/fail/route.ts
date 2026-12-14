import { requireUser } from "@/server/auth";
import { failLink, pendingDevice } from "@/server/device-link";
import { body, json, route } from "@/server/http";

/** Approving device: the reply didn't check out (wrong code or tampering). 3 failed rounds cancel the request. */
export const POST = route<RouteContext<"/api/me/devices/[id]/link/fail">>(async (req, ctx) => {
  const { id } = await ctx.params;
  const { user, sessionId } = requireUser(req, { mfaExempt: true });
  const d = pendingDevice(user.id, id);
  const b = await body<{ round: number }>(req);
  return json(failLink(req, d, { user, sessionId }, b.round));
});
