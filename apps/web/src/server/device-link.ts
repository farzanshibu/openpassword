import "server-only";
import type { DeviceLinkRound, EncBlob } from "@openpassword/core";
import { endSessions } from "./credentials";
import { one, run, tx } from "./db";
import { HttpError, appUrl, logActivity, type UserRow } from "./http";
import { sendMail } from "./mail";
import { msg } from "@openpassword/core";

/**
 * Relay for code-checked SSO device linking (packages/core/src/device-link.ts, docs/device-linking.md).
 *
 * The server only stores and forwards the opaque messages of the current round — it never sees the code, and can't
 * make either side accept a key it chose. What it enforces is bookkeeping: one approver at a time, rounds expire after
 * 10 minutes, the new device replies once per round, and 3 failed rounds cancel the request.
 */

export const LINK_TTL = 10 * 60_000;
export const MAX_LINK_FAILURES = 3;

export interface LinkRow {
  device_id: string;
  user_id: string;
  round: number;
  approver_kind: "device" | "admin";
  approver_user_id: string;
  approver_session_id: string;
  msg_a: string;
  msg_b: string | null;
  final: string | null;
  failures: number;
  created_at: number;
  expires_at: number;
}

export interface PendingDevice {
  id: string;
  user_id: string;
  name: string;
  state: string;
  created_at: number;
}

const B64URL = (n: number) => new RegExp(`^[A-Za-z0-9_-]{${n}}$`);
const isX = (s: unknown) => typeof s === "string" && B64URL(43).test(s);
/** An ML-KEM-768 encapsulation key (1579 base64url characters) or ciphertext (1451). */
const isKem = (v: unknown, chars: number): v is string => typeof v === "string" && v.length === chars && /^[A-Za-z0-9_-]+$/.test(v);

export function linkOf(deviceId: string): LinkRow | undefined {
  return one<LinkRow>("SELECT * FROM device_links WHERE device_id = ?", deviceId);
}

export function toRound(r: LinkRow | undefined): DeviceLinkRound | null {
  if (!r) return null;
  const approver = one<{ name: string }>("SELECT name FROM users WHERE id = ?", r.approver_user_id);
  const expired = r.expires_at < Date.now();
  return {
    round: r.round,
    a: expired ? null : JSON.parse(r.msg_a),
    b: expired || !r.msg_b ? null : JSON.parse(r.msg_b),
    final: r.final ? JSON.parse(r.final) : null,
    failures: r.failures,
    maxFailures: MAX_LINK_FAILURES,
    expiresAt: r.expires_at,
    approver: { kind: r.approver_kind, name: approver?.name ?? "" },
  };
}

export function pendingDevice(userId: string, deviceId: string): PendingDevice {
  const d = one<PendingDevice>("SELECT id, user_id, name, state, created_at FROM devices WHERE id = ? AND user_id = ?", deviceId, userId);
  if (!d || d.state !== "pending") throw new HttpError(404, "not_found", msg("There's no pending request for that device. It may have been approved, denied or cancelled."));
  return d;
}

/** Approver: start (or restart) a round with its first message. */
export function startLink(req: Request, d: PendingDevice, approver: { kind: "device" | "admin"; user: UserRow; sessionId: string }, a: unknown): DeviceLinkRound {
  const m = a as { y?: unknown; nonce?: unknown; kem?: unknown } | null;
  if (!m || !isX(m.y) || typeof m.nonce !== "string" || !B64URL(22).test(m.nonce) || !isKem(m.kem, 1579)) throw new HttpError(400, "invalid", "Invalid link message");
  const now = Date.now();
  const cur = linkOf(d.id);
  if (cur && cur.expires_at > now && cur.approver_session_id !== approver.sessionId) {
    throw new HttpError(409, "link_busy", msg("Someone else is approving this device right now. Try again in a few minutes."));
  }
  if (cur?.final) throw new HttpError(409, "link_done", msg("This device was already approved."));
  const round = (cur?.round ?? 0) + 1;
  run(
    `INSERT INTO device_links (device_id, user_id, round, approver_kind, approver_user_id, approver_session_id, msg_a, msg_b, final, failures, created_at, expires_at)
     VALUES (?,?,?,?,?,?,?,NULL,NULL,?,?,?)
     ON CONFLICT(device_id) DO UPDATE SET round = excluded.round, approver_kind = excluded.approver_kind, approver_user_id = excluded.approver_user_id,
       approver_session_id = excluded.approver_session_id, msg_a = excluded.msg_a, msg_b = NULL, final = NULL, created_at = excluded.created_at, expires_at = excluded.expires_at`,
    d.id, d.user_id, round, approver.kind, approver.user.id, approver.sessionId, JSON.stringify({ y: m.y, nonce: m.nonce, kem: m.kem }), cur?.failures ?? 0, now, now + LINK_TTL,
  );
  logActivity(req, approver.user.account_id, approver.user.id, "device.link.start", { type: "device", id: d.id }, { round, by: approver.kind, ...(approver.kind === "admin" ? { member: d.user_id } : {}) });
  return toRound(linkOf(d.id))!;
}

function current(d: PendingDevice, round: unknown): LinkRow {
  const r = linkOf(d.id);
  if (!r || r.expires_at < Date.now()) throw new HttpError(409, "link_expired", msg("This approval expired. Start again on the approving device."));
  if (r.round !== Number(round)) throw new HttpError(409, "link_round", msg("The approving device started over. Enter the new code it shows."));
  return r;
}

/** New device: its reply for the current round (only the session that made the request, once per round). */
export function replyLink(d: PendingDevice, sessionDeviceId: string | null, round: unknown, b: unknown): DeviceLinkRound {
  if (sessionDeviceId !== d.id) throw new HttpError(403, "forbidden", msg("Only the device that asked to be approved can answer."));
  const m = b as { y?: unknown; confirm?: unknown; kem?: unknown } | null;
  if (!m || !isX(m.y) || typeof m.confirm !== "string" || !B64URL(43).test(m.confirm) || !isKem(m.kem, 1451)) throw new HttpError(400, "invalid", "Invalid link message");
  const r = current(d, round);
  if (r.msg_b) throw new HttpError(409, "link_answered", msg("This device already answered. Wait for the approving device, or start again there."));
  run("UPDATE device_links SET msg_b = ? WHERE device_id = ? AND round = ? AND msg_b IS NULL", JSON.stringify({ y: m.y, confirm: m.confirm, kem: m.kem }), d.id, r.round);
  return toRound(linkOf(d.id))!;
}

function approverOf(r: LinkRow, sessionId: string) {
  if (r.approver_session_id !== sessionId) throw new HttpError(403, "forbidden", msg("Another device is approving this request."));
}

/** Approver: the reply checked out — store the confirmation + encrypted account key; the request is approved. */
export function confirmLink(req: Request, d: PendingDevice, approver: { user: UserRow; sessionId: string }, round: unknown, final: unknown) {
  const f = final as { confirm?: unknown; payload?: EncBlob } | null;
  if (!f || typeof f.confirm !== "string" || !B64URL(43).test(f.confirm) || typeof f.payload?.iv !== "string" || typeof f.payload?.ct !== "string" || f.payload.ct.length > 2000) {
    throw new HttpError(400, "invalid", "Invalid link message");
  }
  const r = current(d, round);
  approverOf(r, approver.sessionId);
  if (!r.msg_b) throw new HttpError(409, "link_waiting", msg("The new device hasn't answered yet."));
  tx(() => {
    run("UPDATE device_links SET final = ?, expires_at = ? WHERE device_id = ?", JSON.stringify({ confirm: f.confirm, payload: { iv: f.payload!.iv, ct: f.payload!.ct } }), Date.now() + LINK_TTL, d.id);
    run("UPDATE devices SET state = 'approved' WHERE id = ?", d.id);
  });
  logActivity(req, approver.user.account_id, approver.user.id, r.approver_kind === "admin" ? "device.approve_admin" : "device.approve", { type: "device", id: d.id }, { round: r.round, method: "code", ...(r.approver_kind === "admin" ? { member: d.user_id } : {}) });
}

/**
 * Approver: the reply didn't check out — a wrong code, or someone tampering with the messages. After 3 failed rounds the
 * request is cancelled (and its session ended) and the person is emailed. Returns the new state, or null when cancelled.
 */
export function failLink(req: Request, d: PendingDevice, approver: { user: UserRow; sessionId: string }, round: unknown): DeviceLinkRound | null {
  const r = current(d, round);
  approverOf(r, approver.sessionId);
  const failures = r.failures + 1;
  logActivity(req, approver.user.account_id, approver.user.id, "device.link.failed", { type: "device", id: d.id }, { round: r.round, failures });
  if (failures < MAX_LINK_FAILURES) {
    run("UPDATE device_links SET failures = ?, msg_b = NULL, expires_at = ? WHERE device_id = ?", failures, Date.now() - 1, d.id);
    return toRound(linkOf(d.id));
  }
  const owner = one<UserRow>("SELECT * FROM users WHERE id = ?", d.user_id)!;
  tx(() => {
    run("DELETE FROM devices WHERE id = ?", d.id);
    endSessions("device_id = ?", [d.id], "device_removed", true);
  });
  logActivity(req, owner.account_id, approver.user.id, "device.link.locked", { type: "device", id: d.id }, { device: d.name, member: d.user_id });
  void sendMail({
    to: owner.email,
    subject: "A new device couldn't be approved for your OpenPassword account",
    title: "Device request cancelled",
    paragraphs: [
      `The code was entered wrong ${MAX_LINK_FAILURES} times while approving ${d.name}, so the request was cancelled and that device was signed out.`,
      "If you were setting up that device, sign in on it again and enter the code carefully. If you weren't, someone may have your single sign-on password: tell your administrator.",
    ],
    action: { label: "Open OpenPassword", url: `${appUrl(req)}/app` },
  });
  return null;
}

/** Approver closed the dialog: the round ends now (no failure counted), so another approver can start. */
export function abandonLink(d: PendingDevice, sessionId: string) {
  run("UPDATE device_links SET expires_at = ?, msg_b = NULL WHERE device_id = ? AND approver_session_id = ? AND final IS NULL", Date.now() - 1, d.id, sessionId);
}

/** After finalize: the link is done; tell the person a device was added. */
export function finishLink(req: Request, user: UserRow, deviceId: string, deviceName: string) {
  const r = linkOf(deviceId);
  run("DELETE FROM device_links WHERE device_id = ?", deviceId);
  const by = r ? one<{ name: string }>("SELECT name FROM users WHERE id = ?", r.approver_user_id)?.name : null;
  logActivity(req, user.account_id, user.id, "device.link.complete", { type: "device", id: deviceId }, { device: deviceName, by: r?.approver_kind ?? "legacy" });
  void sendMail({
    to: user.email,
    subject: "A new device can now unlock your OpenPassword account",
    title: "Device added",
    paragraphs: [
      `${deviceName} was approved${r?.approver_kind === "admin" ? ` by your administrator ${by ?? ""}`.trimEnd() : " from one of your devices"} and can now unlock your account with single sign-on.`,
      "If this wasn't you, remove it in Settings → Devices and tell your administrator.",
    ],
    action: { label: "Open OpenPassword", url: `${appUrl(req)}/app` },
  });
}
