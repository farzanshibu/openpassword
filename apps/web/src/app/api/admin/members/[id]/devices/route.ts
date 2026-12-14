import type { DeviceInfo } from "@openpassword/core";
import { requireAdmin } from "@/server/auth";
import { all, one } from "@/server/db";
import { HttpError, json, route, type UserRow } from "@/server/http";
import { msg } from "@openpassword/core";

type Ctx = RouteContext<"/api/admin/members/[id]/devices">;

/** An SSO member's devices, plus their account key wrapped to the recovery key (for admin approval). */
export const GET = route<Ctx>(async (req, ctx) => {
  const { id } = await ctx.params;
  const { account } = requireAdmin(req);
  const u = one<UserRow>("SELECT * FROM users WHERE id = ? AND account_id = ?", id, account.id);
  if (!u) throw new HttpError(404, "not_found", msg("Person not found"));
  const rows = all<{ id: string; name: string; state: string; public_key: string | null; created_at: number; last_used_at: number | null; ip: string | null }>(
    "SELECT id, name, state, public_key, created_at, last_used_at, ip FROM devices WHERE user_id = ? ORDER BY created_at DESC",
    id,
  );
  return json(
    rows.map((d) => ({
      id: d.id,
      name: d.name,
      state: d.state as DeviceInfo["state"],
      publicKey: d.public_key ? JSON.parse(d.public_key) : null,
      createdAt: d.created_at,
      lastUsedAt: d.last_used_at,
      ip: d.ip,
      linking: d.state === "pending" && !!one("SELECT 1 FROM device_links WHERE device_id = ? AND expires_at > ?", d.id, Date.now()),
      recoveryEncSymKey: u.recovery_enc_sym_key,
      // the account's public key, so the approving admin can bind it into the link (see device-link.ts)
      accountPublicKey: JSON.parse(u.keyset).publicKey,
    })),
  );
});

/**
 * Retired: wrapping the account key to a public key the server hands out let a malicious server substitute its own key.
 * Approve over a code-checked link instead (POST /api/admin/members/[id]/devices/[deviceId]/link).
 */
export const POST = route<Ctx>(async (req) => {
  requireAdmin(req);
  throw new HttpError(410, "link_required", msg("Approving a device now needs the code shown on the device. Reload the admin console and approve it again."));
});
