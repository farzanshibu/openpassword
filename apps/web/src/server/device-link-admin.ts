import "server-only";
import { requireAdmin, type Ctx } from "./auth";
import { one } from "./db";
import { pendingDevice, type PendingDevice } from "./device-link";
import { HttpError, type UserRow } from "./http";
import { msg } from "@openpassword/core";

/**
 * An owner/admin approving someone's new SSO device with the account recovery key (their own device holds it after
 * unlocking). Same code-checked link as between a person's own devices: the admin reads the code shown in the admin
 * console to the person (on a call, in person), who types it on the new device.
 */
export function adminLinkContext(req: Request, memberId: string, deviceId: string): { ctx: Ctx; member: UserRow; device: PendingDevice } {
  const ctx = requireAdmin(req);
  const member = one<UserRow>("SELECT * FROM users WHERE id = ? AND account_id = ?", memberId, ctx.account.id);
  if (!member) throw new HttpError(404, "not_found", msg("Person not found"));
  if (member.id === ctx.user.id) throw new HttpError(400, "own_device", msg("Approve your own devices from one you're already signed in on."));
  if (member.role === "owner" && ctx.user.role !== "owner") throw new HttpError(403, "forbidden", msg("Only owners can approve an owner's devices."));
  return { ctx, member, device: pendingDevice(member.id, deviceId) };
}
