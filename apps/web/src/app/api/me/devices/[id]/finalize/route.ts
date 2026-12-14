import type { EncBlob } from "@openpassword/core";
import { requireUser } from "@/server/auth";
import { one, run, tx } from "@/server/db";
import { finishLink } from "@/server/device-link";
import { HttpError, body, noContent, route } from "@/server/http";
import { msg } from "@openpassword/core";

/** The approved device stores the account key wrapped by its own device key and becomes trusted. */
export const POST = route<RouteContext<"/api/me/devices/[id]/finalize">>(async (req, ctx) => {
  const { id } = await ctx.params;
  const { user, sessionId, deviceId } = requireUser(req, { mfaExempt: true });
  const b = await body<{ encSymKey: EncBlob }>(req, 20_000);
  const d = one<{ state: string; name: string }>("SELECT state, name FROM devices WHERE id = ? AND user_id = ?", id, user.id);
  if (!d || d.state !== "approved") throw new HttpError(409, "not_approved", msg("This device hasn't been approved yet"));
  if (deviceId && deviceId !== id) throw new HttpError(403, "forbidden", msg("Only the approved device can finish setting itself up."));
  if (!b.encSymKey?.ct) throw new HttpError(400, "invalid", "Invalid key");
  tx(() => {
    run("UPDATE devices SET state = 'trusted', enc_sym_key = ?, enc_sym_key_for_device = NULL, last_used_at = ? WHERE id = ?", JSON.stringify(b.encSymKey), Date.now(), id);
    run("UPDATE sessions SET device_id = ? WHERE id = ?", id, sessionId);
  });
  finishLink(req, user, id, d.name);
  return noContent();
});
