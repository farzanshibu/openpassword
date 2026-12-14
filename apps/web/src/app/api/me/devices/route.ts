import type { DeviceInfo } from "@openpassword/core";
import { deviceLabel, requireUser } from "@/server/auth";
import { all, one, run } from "@/server/db";
import { HttpError, body, clientIp, json, logActivity, newId, route } from "@/server/http";
import { msg } from "@openpassword/core";

export interface DeviceRow {
  id: string;
  user_id: string;
  name: string;
  public_key: string | null;
  enc_sym_key: string | null;
  enc_sym_key_for_device: string | null;
  state: string;
  created_at: number;
  last_used_at: number | null;
  ip?: string | null;
}

export const toDevice = (d: DeviceRow): DeviceInfo => ({
  id: d.id,
  name: d.name,
  state: d.state as DeviceInfo["state"],
  publicKey: d.public_key ? JSON.parse(d.public_key) : null,
  createdAt: d.created_at,
  lastUsedAt: d.last_used_at,
  ip: d.ip ?? null,
  linking: d.state === "pending" && !!one("SELECT 1 FROM device_links WHERE device_id = ? AND expires_at > ?", d.id, Date.now()),
});

export const GET = route(async (req) => {
  const { user } = requireUser(req, { mfaExempt: true });
  return json(all<DeviceRow>("SELECT * FROM devices WHERE user_id = ? ORDER BY created_at DESC", user.id).map(toDevice));
});

/**
 * A new browser/device asks to be trusted. A trusted device (or an administrator, through the recovery key) approves it
 * over a code-checked link (see server/device-link.ts); this session becomes the only one that can answer for it.
 */
export const POST = route(async (req) => {
  const { user, account, sessionId, deviceId } = requireUser(req, { mfaExempt: true });
  if (user.auth_method !== "sso") throw new HttpError(400, "not_sso", msg("Device approval is only used with single sign-on."));
  const b = await body<{ name?: string }>(req, 20_000);
  // this session's earlier request (e.g. one whose code was entered wrong) is replaced
  if (deviceId) run("DELETE FROM devices WHERE id = ? AND user_id = ? AND state = 'pending'", deviceId, user.id);
  run("DELETE FROM devices WHERE user_id = ? AND state = 'pending' AND created_at < ?", user.id, Date.now() - 864e5);
  // at most a few open requests per person, so nobody gets a wall of approval banners
  const open = one<{ n: number }>("SELECT COUNT(*) n FROM devices WHERE user_id = ? AND state = 'pending'", user.id)!.n;
  if (open >= 5) throw new HttpError(429, "rate_limited", msg("There are already several devices waiting for approval. Approve or deny them first."));
  const id = newId();
  run("INSERT INTO devices (id, user_id, name, public_key, state, created_at, ip) VALUES (?,?,?,NULL,'pending',?,?)", id, user.id, deviceLabel(req, typeof b.name === "string" ? b.name : undefined), Date.now(), clientIp(req));
  run("UPDATE sessions SET device_id = ? WHERE id = ?", id, sessionId);
  logActivity(req, account.id, user.id, "device.request", { type: "device", id });
  return json({ id });
});
