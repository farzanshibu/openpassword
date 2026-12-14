import type { DeviceSession } from "@openpassword/core";
import { requireUser } from "@/server/auth";
import { all } from "@/server/db";
import { json, route } from "@/server/http";

export const GET = route(async (req) => {
  const { user, sessionId } = requireUser(req);
  const rows = all<{ id: string; device_name: string; created_at: number; last_seen_at: number; ip: string | null }>(
    "SELECT id, device_name, created_at, last_seen_at, ip FROM sessions WHERE user_id = ? AND expires_at > ? ORDER BY last_seen_at DESC",
    user.id,
    Date.now(),
  );
  return json(
    rows.map<DeviceSession>((r) => ({ id: r.id, deviceName: r.device_name, createdAt: r.created_at, lastSeenAt: r.last_seen_at, ip: r.ip, current: r.id === sessionId })),
  );
});
