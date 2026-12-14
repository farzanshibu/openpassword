import { requireUser } from "@/server/auth";
import { one } from "@/server/db";
import { abandonLink, linkOf, pendingDevice, replyLink, startLink, toRound } from "@/server/device-link";
import { HttpError, body, json, noContent, route } from "@/server/http";
import { msg } from "@openpassword/core";

type Ctx = RouteContext<"/api/me/devices/[id]/link">;

/** Only one of my trusted devices (holding the account key) can approve, and not the requesting device itself. */
function approverSession(userId: string, deviceId: string | null, requestId: string) {
  if (!deviceId || deviceId === requestId || !one("SELECT 1 FROM devices WHERE id = ? AND user_id = ? AND state = 'trusted'", deviceId, userId)) {
    throw new HttpError(403, "not_trusted", msg("Approve new devices from a device that's already set up for your account."));
  }
}

/** Approving device: start a round (its first PAKE message). */
export const POST = route<Ctx>(async (req, ctx) => {
  const { id } = await ctx.params;
  const { user, sessionId, deviceId } = requireUser(req, { mfaExempt: true });
  const d = pendingDevice(user.id, id);
  approverSession(user.id, deviceId, id);
  const b = await body<{ a: unknown }>(req, 10_000);
  return json(startLink(req, d, { kind: "device", user, sessionId }, b.a));
});

/** Approving device: poll for the new device's reply. */
export const GET = route<Ctx>(async (req, ctx) => {
  const { id } = await ctx.params;
  const { user } = requireUser(req, { mfaExempt: true });
  pendingDevice(user.id, id);
  const r = toRound(linkOf(id));
  if (!r) throw new HttpError(404, "not_found", msg("No approval in progress for that device"));
  return json(r);
});

/** New device: its reply for the current round. */
export const PUT = route<Ctx>(async (req, ctx) => {
  const { id } = await ctx.params;
  const { user, deviceId } = requireUser(req, { mfaExempt: true });
  const d = pendingDevice(user.id, id);
  const b = await body<{ round: number; b: unknown }>(req, 10_000);
  return json(replyLink(d, deviceId, b.round, b.b));
});

/** Approving device: stop (the dialog was closed). */
export const DELETE = route<Ctx>(async (req, ctx) => {
  const { id } = await ctx.params;
  const { user, sessionId } = requireUser(req, { mfaExempt: true });
  abandonLink(pendingDevice(user.id, id), sessionId);
  return noContent();
});
