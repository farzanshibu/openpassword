import { requireUser } from "@/server/auth";
import { confirmLink, pendingDevice } from "@/server/device-link";
import { body, noContent, route } from "@/server/http";

/** Approving device: the new device's reply checked out — send the confirmation and the encrypted account key. */
export const POST = route<RouteContext<"/api/me/devices/[id]/link/confirm">>(async (req, ctx) => {
  const { id } = await ctx.params;
  const { user, sessionId } = requireUser(req, { mfaExempt: true });
  const d = pendingDevice(user.id, id);
  const b = await body<{ round: number; final: unknown }>(req, 20_000);
  confirmLink(req, d, { user, sessionId }, b.round, b.final);
  return noContent();
});
