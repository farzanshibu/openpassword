import "server-only";
import crypto from "node:crypto";
import {
  EVENT_STREAMS,
  type AuditEvent,
  type EventPage,
  type EventStream,
  type EventTokenInfo,
  type ItemUsageAction,
  type ItemUsageEvent,
  type ItemUsageField,
  type SignInAttemptEvent,
} from "@openpassword/core";
import { throttle } from "./auth";
import { all, one, run } from "./db";
import { HttpError, sha256hex } from "./http";

/**
 * Events API: read-only access to an account's sign-in attempts, item usage and audit events for SIEM tools,
 * with tokens an owner or administrator creates (scoped to streams, expiring, revocable; stored as SHA-256
 * hashes). Pages are ordered oldest first; a cursor marks the last event returned, so polling with it later
 * returns only newer events. See docs/events-api.md.
 */

export const TOKEN_PREFIX = "opwev_";
const MAX_LIMIT = 1000;
const DEFAULT_LIMIT = 100;
/** sign-in attempts; every other activity entry is an audit event */
const SIGNIN_ACTIONS = ["signin", "signin.failed"];

export interface EventTokenRow {
  id: string;
  account_id: string;
  name: string;
  token_hash: string;
  scopes: string;
  created_by: string | null;
  created_at: number;
  expires_at: number | null;
  revoked_at: number | null;
  last_used_at: number | null;
}

export function toTokenInfo(r: EventTokenRow & { creator?: string | null }): EventTokenInfo {
  return {
    id: r.id,
    name: r.name,
    scopes: JSON.parse(r.scopes),
    createdAt: r.created_at,
    createdBy: r.creator ?? null,
    expiresAt: r.expires_at,
    revokedAt: r.revoked_at,
    lastUsedAt: r.last_used_at,
  };
}

export function newEventToken(): { token: string; hash: string } {
  const token = TOKEN_PREFIX + crypto.randomBytes(32).toString("base64url");
  return { token, hash: sha256hex(token) };
}

/** The Events API token of a request (Authorization: Bearer opwev_…). 401 when missing, unknown, expired or revoked. */
export function requireEventToken(req: Request): EventTokenRow {
  const auth = req.headers.get("authorization") ?? "";
  const token = auth.startsWith("Bearer ") ? auth.slice(7).trim() : "";
  if (!token.startsWith(TOKEN_PREFIX)) throw new HttpError(401, "unauthorized", "An Events API token is required (Authorization: Bearer opwev_…)");
  const row = one<EventTokenRow>("SELECT * FROM event_tokens WHERE token_hash = ?", sha256hex(token));
  if (!row) throw new HttpError(401, "unauthorized", "Unknown Events API token");
  if (row.revoked_at) throw new HttpError(401, "token_revoked", "This Events API token was revoked");
  const now = Date.now();
  if (row.expires_at && row.expires_at <= now) throw new HttpError(401, "token_expired", "This Events API token expired");
  throttle(`events:${row.id}`, 600, 60_000);
  if (!row.last_used_at || now - row.last_used_at > 60_000) run("UPDATE event_tokens SET last_used_at = ? WHERE id = ?", now, row.id);
  return row;
}

export const isStream = (s: string): s is EventStream => (EVENT_STREAMS as readonly string[]).includes(s);

// ───────────────────────────── cursors ─────────────────────────────

/**
 * Pages follow insertion order (SQLite rowid; on PostgreSQL an identity column of that name, drawn under the write lock
 * so rows become visible in its order: db.ts, pg-sync.ts), so an event recorded after a page was read always comes
 * after its cursor, even when clocks or timestamps tie.
 */
interface Cursor {
  /** stream */
  s: EventStream;
  /** rowid of the last event returned */
  r: number;
  /** time range (ms, inclusive) of a reset */
  st?: number;
  e?: number;
}

const encodeCursor = (c: Cursor) => Buffer.from(JSON.stringify(c)).toString("base64url");

function decodeCursor(raw: string, stream: EventStream): Cursor {
  try {
    const c = JSON.parse(Buffer.from(raw, "base64url").toString("utf8")) as Cursor;
    const optNum = (v: unknown) => v === undefined || typeof v === "number";
    if (c.s !== stream || typeof c.r !== "number" || !optNum(c.st) || !optNum(c.e)) throw new Error("bad");
    return c;
  } catch {
    throw new HttpError(400, "invalid_cursor", "Invalid cursor (cursors belong to one stream)");
  }
}

function parseTime(v: string | null, name: string): number | undefined {
  if (v === null || v === "") return undefined;
  const t = /^\d+$/.test(v) ? Number(v) : Date.parse(v);
  if (!Number.isFinite(t)) throw new HttpError(400, "invalid", `Invalid ${name} (use an ISO 8601 time or milliseconds)`);
  return t;
}

/**
 * Where a page starts: from `cursor`, or a reset from `start_time` (default: the oldest event kept) up to
 * `end_time` (default: none, so the cursor keeps following new events).
 */
export function pageRequest(url: URL, stream: EventStream): { from: Cursor; limit: number } {
  const q = url.searchParams;
  const limitRaw = Number(q.get("limit") ?? DEFAULT_LIMIT);
  const limit = Math.max(1, Math.min(MAX_LIMIT, Number.isFinite(limitRaw) ? Math.floor(limitRaw) : DEFAULT_LIMIT));
  const cursor = q.get("cursor");
  if (cursor) return { from: decodeCursor(cursor, stream), limit };
  const start = parseTime(q.get("start_time"), "start_time");
  const end = parseTime(q.get("end_time"), "end_time");
  return { from: { s: stream, r: 0, ...(start !== undefined ? { st: start } : {}), ...(end !== undefined ? { e: end } : {}) }, limit };
}

const iso = (ms: number) => new Date(ms).toISOString();

interface ActivityRow {
  rid: number;
  id: string;
  user_id: string | null;
  action: string;
  target_type: string | null;
  target_id: string | null;
  details: string;
  ip: string | null;
  created_at: number;
  name: string | null;
  email: string | null;
  target_name: string | null;
  target_email: string | null;
}

function page<R extends { rid: number }, T>(rows: R[], from: Cursor, limit: number, map: (r: R) => T): EventPage<T> {
  const has_more = rows.length > limit;
  const slice = rows.slice(0, limit);
  const last = slice.at(-1);
  return { items: slice.map(map), cursor: encodeCursor(last ? { ...from, r: last.rid } : from), has_more };
}

/** rowid after the cursor, within its time range. */
function after(alias: string, c: Cursor): { sql: string; params: number[] } {
  const parts = [`${alias}.rowid > ?`];
  const params = [c.r];
  if (c.st !== undefined) {
    parts.push(`${alias}.created_at >= ?`);
    params.push(c.st);
  }
  if (c.e !== undefined) {
    parts.push(`${alias}.created_at <= ?`);
    params.push(c.e);
  }
  return { sql: parts.join(" AND "), params };
}

export function readStream(accountId: string, stream: EventStream, from: Cursor, limit: number): EventPage<SignInAttemptEvent | ItemUsageEvent | AuditEvent> {
  if (stream === "itemusages") {
    const w = after("u", from);
    const rows = all<{ rid: number; id: string; user_id: string | null; vault_id: string; item_id: string; action: string; field: string | null; client: string | null; ip: string | null; created_at: number; name: string | null; email: string | null }>(
      `SELECT u.rowid rid, u.*, us.name, us.email FROM item_usage u LEFT JOIN users us ON us.id = u.user_id
        WHERE u.account_id = ? AND ${w.sql} ORDER BY u.rowid LIMIT ?`,
      accountId,
      ...w.params,
      limit + 1,
    );
    return page(rows, from, limit, (r): ItemUsageEvent => ({
      uuid: r.id,
      timestamp: iso(r.created_at),
      action: r.action as ItemUsageAction,
      field: (r.field as ItemUsageField) ?? null,
      vault_uuid: r.vault_id,
      item_uuid: r.item_id,
      user: { uuid: r.user_id, name: r.name, email: r.email },
      client: { app_name: r.client, ip_address: r.ip },
    }));
  }
  const w = after("a", from);
  const marks = SIGNIN_ACTIONS.map(() => "?").join(",");
  const rows = all<ActivityRow>(
    `SELECT a.rowid rid, a.*, u.name, u.email, t.name target_name, t.email target_email FROM activity a
       LEFT JOIN users u ON u.id = a.user_id
       LEFT JOIN users t ON a.target_type = 'user' AND t.id = a.target_id
      WHERE a.account_id = ? AND a.action ${stream === "signinattempts" ? "IN" : "NOT IN"} (${marks}) AND ${w.sql}
      ORDER BY a.rowid LIMIT ?`,
    accountId,
    ...SIGNIN_ACTIONS,
    ...w.params,
    limit + 1,
  );
  if (stream === "signinattempts") {
    return page(rows, from, limit, (r): SignInAttemptEvent => {
      const d = JSON.parse(r.details) as Record<string, unknown>;
      const failed = r.action === "signin.failed";
      return {
        uuid: r.id,
        timestamp: iso(r.created_at),
        category: failed ? (d.reason === "mfa" ? "mfa_failed" : "credentials_failed") : "success",
        type: failed ? "failed" : String(d.method ?? "password"),
        target_user: { uuid: r.target_id ?? r.user_id, name: r.target_name ?? r.name, email: r.target_email ?? r.email },
        client: { ip_address: r.ip, device: typeof d.device === "string" ? d.device : null },
        details: d,
      };
    });
  }
  return page(rows, from, limit, (r): AuditEvent => ({
    uuid: r.id,
    timestamp: iso(r.created_at),
    action: r.action,
    actor: { uuid: r.user_id, name: r.name, email: r.email },
    object_type: r.target_type,
    object_uuid: r.target_id,
    aux_info: JSON.parse(r.details),
    session: { ip_address: r.ip },
  }));
}
