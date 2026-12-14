import { EVENT_STREAMS, USERS_API_SCOPES, type ApiTokenScope } from "@openpassword/core";
import { requireAdmin } from "@/server/auth";
import { all, one, run } from "@/server/db";
import { newEventToken, toTokenInfo, type EventTokenRow } from "@/server/events";
import { HttpError, body, json, logActivity, newId, route } from "@/server/http";
import { msg } from "@openpassword/core";

const MAX_TOKENS = 50;
const SCOPES: readonly string[] = [...EVENT_STREAMS, ...USERS_API_SCOPES];

/** Events API and Users API tokens of the account (never the tokens themselves). */
export const GET = route(async (req) => {
  const { account } = requireAdmin(req);
  const rows = all<EventTokenRow & { creator: string | null }>(
    "SELECT t.*, u.name creator FROM event_tokens t LEFT JOIN users u ON u.id = t.created_by WHERE t.account_id = ? ORDER BY t.created_at DESC",
    account.id,
  );
  return json(rows.map(toTokenInfo));
});

/** Create a token: name, scopes (event streams, users:read, users:write) and expiry in days (null: never). The token is returned once. */
export const POST = route(async (req) => {
  const { user, account } = requireAdmin(req);
  const b = await body<{ name?: string; scopes?: string[]; expiresInDays?: number | null }>(req);
  const name = String(b.name ?? "").trim().slice(0, 100);
  if (!name) throw new HttpError(400, "invalid", msg("Give the token a name"));
  const scopes = [...new Set(Array.isArray(b.scopes) ? b.scopes : [])];
  if (!scopes.length || !scopes.every((s) => SCOPES.includes(s))) throw new HttpError(400, "invalid", msg("Choose what the token can do"));
  const days = b.expiresInDays;
  if (days !== null && days !== undefined && (!Number.isInteger(days) || days < 1 || days > 730)) throw new HttpError(400, "invalid", msg("Expiry must be 1–730 days, or none"));
  const n = one<{ n: number }>("SELECT COUNT(*) n FROM event_tokens WHERE account_id = ? AND revoked_at IS NULL", account.id)!.n;
  if (n >= MAX_TOKENS) throw new HttpError(400, "too_many", `An account can have up to ${MAX_TOKENS} active tokens`);
  const { token, hash } = newEventToken();
  const id = newId();
  const now = Date.now();
  const expiresAt = days ? now + days * 864e5 : null;
  run(
    "INSERT INTO event_tokens (id, account_id, name, token_hash, scopes, created_by, created_at, expires_at) VALUES (?,?,?,?,?,?,?,?)",
    id, account.id, name, hash, JSON.stringify(scopes as ApiTokenScope[]), user.id, now, expiresAt,
  );
  logActivity(req, account.id, user.id, "events.token_create", { type: "event_token", id }, { name, scopes, expiresAt });
  const row = one<EventTokenRow>("SELECT * FROM event_tokens WHERE id = ?", id)!;
  return json({ ...toTokenInfo({ ...row, creator: user.name }), token });
});
