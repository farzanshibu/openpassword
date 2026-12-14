import { requireUser } from "@/server/auth";
import { endSessions } from "@/server/credentials";
import { one, run } from "@/server/db";
import { linkOf, toRound } from "@/server/device-link";
import { HttpError, json, logActivity, noContent, route } from "@/server/http";
import type { DeviceRow } from "../route";
import { msg } from "@openpassword/core";

type Ctx = RouteContext<"/api/me/devices/[id]">;

function device(userId: string, id: string) {
  const d = one<DeviceRow>("SELECT * FROM devices WHERE id = ? AND user_id = ?", id, userId);
  if (!d) throw new HttpError(404, "not_found", msg("Device not found"));
  return d;
}

/**
 * A trusted device's wrapped account key (by its device key); for a pending request, the current link round so the new
 * device can answer it. `encSymKeyForDevice` is only set for approvals made before code-checked linking.
 */
export const GET = route<Ctx>(async (req, ctx) => {
  const { id } = await ctx.params;
  const { user, sessionId, deviceId } = requireUser(req, { mfaExempt: true });
  const d = device(user.id, id);
  if (d.state === "trusted") {
    run("UPDATE devices SET last_used_at = ? WHERE id = ?", Date.now(), id);
    // this session belongs to that device (so removing the device ends it)
    if (!deviceId) run("UPDATE sessions SET device_id = ? WHERE id = ?", id, sessionId);
  }
  return json({
    state: d.state,
    encSymKey: d.state === "trusted" && d.enc_sym_key ? JSON.parse(d.enc_sym_key) : null,
    encSymKeyForDevice: d.state === "approved" ? d.enc_sym_key_for_device : null,
    link: d.state === "pending" || d.state === "approved" ? toRound(linkOf(id)) : null,
    // the request was made by this session (so it can answer it)
    mine: deviceId === id,
  });
});

/** Deny a request, or remove a trusted device: its sessions end and it's told to forget its device key. */
export const DELETE = route<Ctx>(async (req, ctx) => {
  const { id } = await ctx.params;
  const { user, account } = requireUser(req, { mfaExempt: true });
  const d = device(user.id, id);
  run("DELETE FROM devices WHERE id = ?", id);
  endSessions("device_id = ?", [id], "device_removed", true);
  logActivity(req, account.id, user.id, d.state === "pending" ? "device.deny" : "device.remove", { type: "device", id });
  return noContent();
});
