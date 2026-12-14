import { requireUser } from "@/server/auth";
import { endSessions } from "@/server/credentials";
import { HttpError, logActivity, noContent, route } from "@/server/http";
import { msg } from "@openpassword/core";

/**
 * Sign another device out. With ?forget=1 ("Remove this device") the device is also told, the next time it contacts the
 * server, to delete what it keeps for the account (offline copy, saved Secret Key, device key).
 */
export const DELETE = route<RouteContext<"/api/me/sessions/[id]">>(async (req, ctx) => {
  const { id } = await ctx.params;
  const { user, account, sessionId } = requireUser(req);
  const forget = new URL(req.url).searchParams.get("forget") === "1";
  if (id === sessionId && forget) throw new HttpError(400, "current_device", msg("To remove this device, sign out of it."));
  const n = endSessions("id = ? AND user_id = ?", [id, user.id], forget ? "device_removed" : "signed_out_elsewhere", forget);
  if (!n) throw new HttpError(404, "not_found", msg("That device isn't signed in any more."));
  logActivity(req, account.id, user.id, forget ? "device.remove" : "session.revoke", { type: "session", id });
  return noContent();
});
