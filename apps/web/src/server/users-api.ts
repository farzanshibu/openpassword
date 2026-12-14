import "server-only";
import type { ApiTokenScope, UsersApiScope } from "@openpassword/core";
import { throttle } from "./auth";
import { all, one, run, tx } from "./db";
import { requireEventToken, type EventTokenRow } from "./events";
import { HttpError, clientIp, logActivity, type UserRow } from "./http";

/**
 * Users API: list, read, suspend and reactivate the people of an account from scripts, with the same tokens as the
 * Events API (scopes users:read / users:write). It never touches owners, keys or vaults. See docs/users-api.md.
 */

type Person = UserRow & { rid: number; external_id: string | null; scim_provisioned: number; scim_suspended_from: string | null };

export interface ApiUser {
  uuid: string;
  email: string;
  name: string;
  role: string;
  /** "invited": signed up, waiting for an administrator to confirm them */
  state: string;
  authMethod: "password" | "sso";
  mfaEnabled: boolean;
  createdAt: string;
  lastAuthAt: string | null;
  /** "scim": the identity provider manages this person */
  managedBy: "scim" | null;
  externalId: string | null;
}

/** Administrators of any kind: at least one must stay active. */
const ADMIN_ROLES = "('owner','admin')";
const PEOPLE = "kind = 'person' AND role != 'provisioner'";
const DEFAULT_LIMIT = 100;
const MAX_LIMIT = 1000;

const scimManaged = (u: Person) => !!u.scim_provisioned || u.external_id !== null;

const toApiUser = (u: Person): ApiUser => ({
  uuid: u.id,
  email: u.email,
  name: u.name,
  role: u.role,
  state: u.state,
  authMethod: u.auth_method === "sso" ? "sso" : "password",
  mfaEnabled: !!u.mfa_enabled_at,
  createdAt: new Date(u.created_at).toISOString(),
  lastAuthAt: u.last_auth_at ? new Date(u.last_auth_at).toISOString() : null,
  managedBy: scimManaged(u) ? "scim" : null,
  externalId: u.external_id,
});

/**
 * A token with the scope, whose creator is still an active owner or administrator: a token never outlives the
 * authority it was made with. Requests are rate limited per token (and failed ones per address).
 */
export function requireUsersToken(req: Request, scope: UsersApiScope): EventTokenRow & { created_by: string } {
  let t: EventTokenRow;
  try {
    t = requireEventToken(req);
  } catch (e) {
    if (e instanceof HttpError && e.status === 401) throttle(`usersapi-fail:${clientIp(req)}`, 30, 60_000);
    throw e;
  }
  if (!(JSON.parse(t.scopes) as ApiTokenScope[]).includes(scope)) throw new HttpError(403, "scope", `This token doesn't have the ${scope} scope`);
  const creator = t.created_by ? one(`SELECT 1 FROM users WHERE id = ? AND account_id = ? AND state = 'active' AND role IN ${ADMIN_ROLES}`, t.created_by, t.account_id) : undefined;
  if (!creator) throw new HttpError(403, "creator_not_admin", "The person who created this token is no longer an active owner or administrator. Create a new token.");
  if (scope === "users:write") throttle(`usersapi-write:${t.id}`, 60, 60_000);
  return t as EventTokenRow & { created_by: string };
}

function person(accountId: string, id: string): Person {
  const u = one<Person>(`SELECT rowid rid, * FROM users WHERE id = ? AND account_id = ? AND ${PEOPLE}`, id, accountId);
  if (!u) throw new HttpError(404, "not_found", "No such user");
  return u;
}

export const getUser = (accountId: string, id: string) => toApiUser(person(accountId, id));

/** People in the order they joined: `{ items, cursor, has_more }`, like the event streams. */
export function listUsers(accountId: string, url: URL) {
  const q = url.searchParams;
  const limitRaw = Number(q.get("limit") ?? DEFAULT_LIMIT);
  const limit = Math.max(1, Math.min(MAX_LIMIT, Number.isFinite(limitRaw) ? Math.floor(limitRaw) : DEFAULT_LIMIT));
  const where = ["account_id = ?", PEOPLE];
  const params: (string | number)[] = [accountId];
  const cursor = q.get("cursor");
  if (cursor) {
    const after = Number(Buffer.from(cursor, "base64url").toString("utf8"));
    if (!Number.isSafeInteger(after) || after < 0) throw new HttpError(400, "invalid_cursor", "Invalid cursor");
    where.push("rowid > ?");
    params.push(after);
  }
  for (const [name, column] of [["state", "state"], ["role", "role"], ["email", "email"]] as const) {
    const v = q.get(name);
    if (v === null) continue;
    where.push(`${column} = ?`);
    params.push(v.trim().toLowerCase());
  }
  const rows = all<Person>(`SELECT rowid rid, * FROM users WHERE ${where.join(" AND ")} ORDER BY rowid LIMIT ?`, ...params, limit + 1);
  const items = rows.slice(0, limit);
  const last = items.at(-1)?.rid;
  return { items: items.map(toApiUser), cursor: last === undefined ? cursor : Buffer.from(String(last)).toString("base64url"), has_more: rows.length > limit };
}

/** Whether the last thing that suspended them was the identity provider (SCIM). */
const suspendedByIdp = (accountId: string, userId: string) =>
  one<{ action: string }>(
    "SELECT action FROM activity WHERE account_id = ? AND target_id = ? AND action IN ('member.suspend','member.reactivate','scim.user.suspend','scim.user.reactivate') ORDER BY rowid DESC LIMIT 1",
    accountId,
    userId,
  )?.action === "scim.user.suspend";

export function setSuspended(req: Request, token: EventTokenRow & { created_by: string }, id: string, suspend: boolean): ApiUser {
  const accountId = token.account_id;
  return tx(() => {
    const u = person(accountId, id);
    if (u.role === "owner") throw new HttpError(403, "owner_protected", "Owners can't be suspended or reactivated through the API. Use the admin console.");
    if (u.state === "recovery" || u.state === "recovery_pending") throw new HttpError(409, "recovery", "Finish or cancel this person's account recovery first");
    if (suspend === (u.state === "suspended")) return toApiUser(u);
    if (suspend) {
      if (u.id === token.created_by) throw new HttpError(409, "self", "A token can't suspend the person who created it");
      if (u.role === "admin" && !one(`SELECT 1 FROM users WHERE account_id = ? AND id != ? AND state = 'active' AND role IN ${ADMIN_ROLES}`, accountId, u.id)) {
        throw new HttpError(409, "last_admin", "An account needs at least one active administrator");
      }
      // someone still waiting for confirmation goes back to waiting when the suspension is lifted
      run("UPDATE users SET state = 'suspended', scim_suspended_from = ? WHERE id = ?", u.state === "active" ? null : u.state, u.id);
      run("DELETE FROM sessions WHERE user_id = ?", u.id);
    } else {
      if (scimManaged(u) && suspendedByIdp(accountId, u.id)) {
        throw new HttpError(409, "scim_deactivated", "Your identity provider deactivated this person. Reactivate them there.");
      }
      run("UPDATE users SET state = ?, scim_suspended_from = NULL WHERE id = ?", u.scim_suspended_from ?? "active", u.id);
    }
    // no signed-in actor: the entry names the token instead
    logActivity(req, accountId, null, suspend ? "member.suspend" : "member.reactivate", { type: "user", id: u.id }, { via: "users_api", tokenId: token.id, name: token.name, email: u.email });
    return toApiUser(person(accountId, id));
  });
}
