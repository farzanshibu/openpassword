import "server-only";
import crypto from "node:crypto";
import type { PublicKeyJwk, ScimAdminInfo, ScimPending, ScimSettings, ScimTokenInfo, UserRole } from "@openpassword/core";
import { PROVISIONER_ROLE } from "@openpassword/core/scim";
import { deleteUser, isManager } from "./admin";
import { normalizeEmail, throttle } from "./auth";
import { all, one, run, tx } from "./db";
import { HttpError, appUrl, clientIp, json, logActivity, newId, route, sha256hex, type UserRow } from "./http";
import { sendMail } from "./mail";
import { needWrappedKey } from "./keys";

/**
 * SCIM 2.0 provisioning (docs/scim.md). An identity provider creates invitations, suspends and removes people and
 * manages group membership with a bearer token. The server holds no keys, so memberships stay pending until the
 * bridge (opw scim-bridge, signed in as the provisioner account) wraps the group key to the person.
 *
 * A SCIM "User" is a person of the account, or a pending invitation; the id stays the same when the invitation
 * turns into a person. Only groups created through SCIM are visible to SCIM.
 */

export const TOKEN_PREFIX = "opwscim_";
export const MAX_TOKENS = 5;
const MAX_PAGE = 200;

const USER_SCHEMA = "urn:ietf:params:scim:schemas:core:2.0:User";
const GROUP_SCHEMA = "urn:ietf:params:scim:schemas:core:2.0:Group";
const LIST_SCHEMA = "urn:ietf:params:scim:api:messages:2.0:ListResponse";
const ERROR_SCHEMA = "urn:ietf:params:scim:api:messages:2.0:Error";

export interface ScimTokenRow {
  id: string;
  account_id: string;
  token_hash: string;
  created_by: string;
  created_at: number;
  expires_at: number | null;
  revoked_at: number | null;
  last_used_at: number | null;
}

type Person = UserRow & { external_id: string | null; scim_provisioned: number; scim_suspended_from: string | null };

export interface InvitationRow {
  id: string;
  account_id: string;
  email: string;
  role: string;
  token_hash: string;
  invited_by: string;
  created_at: number;
  accepted_at: number | null;
  external_id: string | null;
  /** not null: created (or taken over) by SCIM */
  scim_name: string | null;
  scim_suspended: number;
}

interface Group {
  id: string;
  account_id: string;
  name: string;
  external_id: string | null;
  public_key: string | null;
  created_at: number;
}

type Resource = { kind: "person"; row: Person } | { kind: "invitation"; row: InvitationRow };

// ───────────────────────────── settings and tokens ─────────────────────────────

const DEFAULT_SETTINGS: ScimSettings = { onDelete: "suspend", guestUserType: "Guest", guestGroup: "" };

export function scimSettings(accountId: string): ScimSettings {
  const r = one<{ scim: string }>("SELECT scim FROM accounts WHERE id = ?", accountId);
  return { ...DEFAULT_SETTINGS, ...(r ? JSON.parse(r.scim) : {}) };
}

export function saveScimSettings(accountId: string, patch: Partial<ScimSettings>): ScimSettings {
  const cur = scimSettings(accountId);
  if (patch.onDelete !== undefined && patch.onDelete !== "suspend" && patch.onDelete !== "delete") throw new HttpError(400, "invalid", "onDelete must be suspend or delete");
  const next: ScimSettings = {
    onDelete: patch.onDelete ?? cur.onDelete,
    guestUserType: String(patch.guestUserType ?? cur.guestUserType).trim().slice(0, 80),
    guestGroup: String(patch.guestGroup ?? cur.guestGroup).trim().slice(0, 80),
  };
  run("UPDATE accounts SET scim = ? WHERE id = ?", JSON.stringify(next), accountId);
  return next;
}

export function newScimToken(): { token: string; hash: string } {
  const token = TOKEN_PREFIX + crypto.randomBytes(32).toString("base64url");
  return { token, hash: sha256hex(token) };
}

export const toScimTokenInfo = (r: ScimTokenRow & { creator?: string | null }): ScimTokenInfo => ({
  id: r.id,
  createdAt: r.created_at,
  createdBy: r.creator ?? null,
  expiresAt: r.expires_at,
  revokedAt: r.revoked_at,
  lastUsedAt: r.last_used_at,
});

/** The SCIM token of a request (Authorization: Bearer opwscim_…). 401 when missing, unknown, expired or revoked. */
function requireScimToken(req: Request): ScimTokenRow {
  const m = /^Bearer\s+(\S+)$/i.exec(req.headers.get("authorization") ?? "");
  const token = m?.[1] ?? "";
  if (!token.startsWith(TOKEN_PREFIX)) throw new HttpError(401, "unauthorized", "A SCIM token is required (Authorization: Bearer opwscim_…)");
  const row = one<ScimTokenRow>("SELECT * FROM scim_tokens WHERE token_hash = ?", sha256hex(token));
  const now = Date.now();
  const bad = !row ? "Unknown SCIM token" : row.revoked_at ? "This SCIM token was revoked" : row.expires_at && row.expires_at <= now ? "This SCIM token expired" : null;
  if (bad || !row) {
    throttle(`scimfail:${clientIp(req)}`, 30, 60_000);
    throw new HttpError(401, "unauthorized", bad ?? "Unknown SCIM token");
  }
  throttle(`scim:${row.id}`, 600, 60_000);
  if (!row.last_used_at || now - row.last_used_at > 60_000) run("UPDATE scim_tokens SET last_used_at = ? WHERE id = ?", now, row.id);
  return row;
}

// ───────────────────────────── protocol plumbing ─────────────────────────────

export class ScimError extends HttpError {
  scimType?: string;
  constructor(status: number, scimType: string | undefined, detail: string) {
    super(status, scimType ?? "scim", detail);
    this.scimType = scimType;
  }
}

export const scimJson = (data: unknown, status = 200, headers: Record<string, string> = {}) =>
  json(data, { status, headers: { "content-type": "application/scim+json", ...headers } });

export function scimError(status: number, detail: string, scimType?: string, headers?: Record<string, string>) {
  return scimJson({ schemas: [ERROR_SCHEMA], status: String(status), ...(scimType ? { scimType } : {}), detail }, status, headers);
}

/** A SCIM route: authenticates the token and answers errors in SCIM's error format. */
export function scimRoute<C>(fn: (req: Request, token: ScimTokenRow, ctx: C) => Promise<Response> | Response) {
  return route<C>(async (req, ctx) => {
    try {
      return await fn(req, requireScimToken(req), ctx);
    } catch (e) {
      if (e instanceof HttpError) return scimError(e.status, e.message, e instanceof ScimError ? e.scimType : e.status === 400 ? "invalidValue" : undefined, e.headers);
      throw e;
    }
  });
}

const str = (v: unknown, max = 200) => (typeof v === "string" ? v.trim().slice(0, max) : "");
const bool = (v: unknown): boolean | undefined =>
  typeof v === "boolean" ? v : typeof v === "string" && /^(true|false)$/i.test(v) ? v.toLowerCase() === "true" : undefined;
const same = (a: string, b: string) => a.toLowerCase() === b.toLowerCase();

const logScim = (req: Request, accountId: string, action: string, target: { type?: string; id?: string }, details: Record<string, unknown> = {}) =>
  logActivity(req, accountId, null, `scim.${action}`, target, details);

// ───────────────────────────── users ─────────────────────────────

const person = (accountId: string, id: string) => one<Person>("SELECT * FROM users WHERE id = ? AND account_id = ? AND kind = 'person'", id, accountId);
const invitation = (accountId: string, id: string) =>
  one<InvitationRow>("SELECT * FROM invitations WHERE id = ? AND account_id = ? AND accepted_at IS NULL AND scim_name IS NOT NULL", id, accountId);

function findResource(accountId: string, id: string): Resource | null {
  const u = person(accountId, id);
  if (u) return { kind: "person", row: u };
  const i = invitation(accountId, id);
  return i ? { kind: "invitation", row: i } : null;
}

function requireResource(accountId: string, id: string): Resource {
  const r = findResource(accountId, id);
  if (!r) throw new ScimError(404, undefined, "User not found");
  return r;
}

function userResource(req: Request, r: Resource) {
  const invite = r.kind === "invitation";
  const name = r.kind === "invitation" ? r.row.scim_name || r.row.email : r.row.name;
  const [given, ...family] = name.split(" ");
  const active = r.kind === "invitation" ? !r.row.scim_suspended : r.row.state !== "suspended";
  const groups = all<{ id: string; name: string }>(
    invite
      ? "SELECT g.id, g.name FROM pending_invitation_memberships p JOIN groups_ g ON g.id = p.group_id WHERE p.invitation_id = ?"
      : `SELECT g.id, g.name FROM groups_ g WHERE g.scim_managed = 1 AND g.id IN (
           SELECT group_id FROM group_members WHERE user_id = ?1 UNION SELECT group_id FROM pending_memberships WHERE user_id = ?1)`,
    r.row.id,
  );
  return {
    schemas: [USER_SCHEMA],
    id: r.row.id,
    ...(r.row.external_id ? { externalId: r.row.external_id } : {}),
    userName: r.row.email,
    name: { formatted: name, givenName: given, familyName: family.join(" ") },
    displayName: name,
    emails: [{ value: r.row.email, type: "work", primary: true }],
    userType: r.row.role === "guest" ? "Guest" : "Member",
    active,
    groups: groups.map((g) => ({ value: g.id, display: g.name })),
    meta: { resourceType: "User", created: new Date(r.row.created_at).toISOString(), location: `${appUrl(req)}/scim/v2/Users/${r.row.id}` },
  };
}

/** The attributes of a user that SCIM can set; unknown ones are ignored. */
interface UserChanges {
  userName?: string;
  active?: boolean;
  externalId?: string;
  name?: string;
  given?: string;
  family?: string;
  userType?: string;
}

function readUser(b: Record<string, unknown>, into: UserChanges = {}): UserChanges {
  for (const [k, v] of Object.entries(b)) setUserAttribute(into, k, v);
  return into;
}

function setUserAttribute(c: UserChanges, path: string, v: unknown) {
  const key = path.replace(`${USER_SCHEMA}:`, "").toLowerCase();
  if (key === "active") c.active = bool(v) ?? c.active;
  else if (key === "username") c.userName = str(v, 254);
  else if (key === "externalid") c.externalId = str(v, 255);
  else if (key === "displayname" || key === "name.formatted") c.name = str(v, 100);
  else if (key === "name.givenname") c.given = str(v, 60);
  else if (key === "name.familyname") c.family = str(v, 60);
  else if (key === "usertype") c.userType = str(v, 80);
  else if (key === "name" && v && typeof v === "object") for (const [k, x] of Object.entries(v)) setUserAttribute(c, `name.${k}`, x);
}

/** `current`: given/family changes keep the other half. */
function changedName(c: UserChanges, current: string): string | undefined {
  if (c.name) return c.name;
  if (c.given === undefined && c.family === undefined) return undefined;
  const [given, ...family] = current.split(" ");
  return [c.given ?? given, c.family ?? family.join(" ")].filter(Boolean).join(" ").slice(0, 100) || undefined;
}

async function sendInvitation(req: Request, accountId: string, email: string, token: string) {
  const account = one<{ name: string }>("SELECT name FROM accounts WHERE id = ?", accountId)!;
  await sendMail({
    to: email,
    subject: `Join ${account.name} on OpenPassword`,
    title: `Join ${account.name}`,
    paragraphs: [`${account.name} invited you to join. Create your account to start using shared vaults.`, "The invitation can be used once."],
    action: { label: "Accept invitation", url: `${appUrl(req)}/signup?invite=${token}` },
  });
}

async function createUser(req: Request, accountId: string, tokenId: string, b: Record<string, unknown>): Promise<Response> {
  const c = readUser(b);
  let email: string;
  try {
    email = normalizeEmail(c.userName);
  } catch {
    throw new ScimError(400, "invalidValue", "userName must be the person's email address. Map userName to the email attribute in your identity provider.");
  }
  if (one("SELECT 1 FROM users WHERE email = ?", email)) throw new ScimError(409, "uniqueness", "Someone with this email address already has an account");
  const settings = scimSettings(accountId);
  const role = settings.guestUserType && c.userType && same(c.userType, settings.guestUserType) ? "guest" : "member";
  const active = c.active ?? true;
  const name = changedName(c, "") ?? "";
  const existing = one<InvitationRow>("SELECT * FROM invitations WHERE account_id = ? AND email = ? AND accepted_at IS NULL", accountId, email);
  if (existing && (existing.scim_name !== null || (existing.role !== "member" && existing.role !== "guest"))) {
    throw new ScimError(409, "uniqueness", "This person has already been invited");
  }
  const id = existing?.id ?? newId();
  const token = crypto.randomBytes(24).toString("base64url");
  if (existing) {
    // an administrator invited them by hand: the identity provider takes the invitation over (its link still works)
    run("UPDATE invitations SET external_id = ?, scim_name = ?, scim_suspended = ? WHERE id = ?", c.externalId || null, name, active ? 0 : 1, id);
  } else {
    // a stolen token must not be able to send mail without limit
    throttle(`scim-invite:${accountId}`, 1000, 3_600_000);
    const by = one<{ created_by: string }>("SELECT created_by FROM scim_tokens WHERE id = ?", tokenId)!.created_by;
    run(
      "INSERT INTO invitations (id, account_id, email, role, token_hash, invited_by, created_at, external_id, scim_name, scim_suspended) VALUES (?,?,?,?,?,?,?,?,?,?)",
      id, accountId, email, role, sha256hex(token), by, Date.now(), c.externalId || null, name, active ? 0 : 1,
    );
  }
  logScim(req, accountId, "user.invite", { type: "invitation", id }, { email, role: existing?.role ?? role });
  if (!existing && active) await sendInvitation(req, accountId, email, token);
  const res = userResource(req, requireResource(accountId, id));
  return scimJson(res, 201, { location: res.meta.location });
}

const OWNER_PROTECTED = "Owners can't be suspended, reactivated or removed through SCIM. Change their role in the admin console first.";

function suspend(req: Request, accountId: string, u: Person) {
  if (u.state === "suspended") return;
  tx(() => {
    run("UPDATE users SET state = 'suspended', scim_suspended_from = ? WHERE id = ?", u.state, u.id);
    run("DELETE FROM sessions WHERE user_id = ?", u.id);
  });
  logScim(req, accountId, "user.suspend", { type: "user", id: u.id }, { email: u.email });
}

async function updateUser(req: Request, accountId: string, r: Resource, c: UserChanges) {
  if (c.userName !== undefined && !same(c.userName, r.row.email)) {
    throw new ScimError(400, "mutability", "The email address of an OpenPassword account can't be changed. Remove the person and invite the new address.");
  }
  const id = r.row.id;
  if (r.kind === "person") {
    const u = r.row;
    if (c.active !== undefined && c.active !== (u.state !== "suspended")) {
      if (u.role === "owner") throw new ScimError(403, undefined, OWNER_PROTECTED);
      if (!c.active) suspend(req, accountId, u);
      else {
        run("UPDATE users SET state = ?, scim_suspended_from = NULL WHERE id = ?", u.scim_suspended_from ?? "active", id);
        logScim(req, accountId, "user.reactivate", { type: "user", id }, { email: u.email });
      }
    }
    const name = changedName(c, u.name);
    if (name && name !== u.name) {
      run("UPDATE users SET name = ? WHERE id = ?", name, id);
      logScim(req, accountId, "user.update", { type: "user", id }, { email: u.email });
    }
    if (c.externalId !== undefined) run("UPDATE users SET external_id = ? WHERE id = ?", c.externalId || null, id);
    return;
  }
  const i = r.row;
  const settings = scimSettings(accountId);
  const name = changedName(c, i.scim_name ?? "");
  if (name !== undefined) run("UPDATE invitations SET scim_name = ? WHERE id = ?", name, id);
  if (c.externalId !== undefined) run("UPDATE invitations SET external_id = ? WHERE id = ?", c.externalId || null, id);
  if (c.userType !== undefined && settings.guestUserType && same(c.userType, settings.guestUserType) && i.role !== "guest") makeGuest(accountId, id);
  if (c.active === false && !i.scim_suspended) {
    run("UPDATE invitations SET scim_suspended = 1 WHERE id = ?", id);
    logScim(req, accountId, "user.suspend", { type: "invitation", id }, { email: i.email });
  } else if (c.active === true && i.scim_suspended) {
    // the earlier link may never have been sent: replace it
    const token = crypto.randomBytes(24).toString("base64url");
    run("UPDATE invitations SET scim_suspended = 0, token_hash = ? WHERE id = ?", sha256hex(token), id);
    logScim(req, accountId, "user.reactivate", { type: "invitation", id }, { email: i.email });
    await sendInvitation(req, accountId, i.email, token);
  }
}

function removeUser(req: Request, accountId: string, r: Resource) {
  const id = r.row.id;
  if (r.kind === "invitation") {
    run("DELETE FROM invitations WHERE id = ?", id);
    logScim(req, accountId, "user.invite_revoke", { type: "invitation", id }, { email: r.row.email });
    return;
  }
  const u = r.row;
  if (u.role === "owner") throw new ScimError(403, undefined, OWNER_PROTECTED);
  if (scimSettings(accountId).onDelete === "suspend") return suspend(req, accountId, u);
  deleteUser(id);
  run("DELETE FROM invitations WHERE id = ? AND account_id = ?", id, accountId);
  logScim(req, accountId, "user.delete", { type: "user", id }, { email: u.email });
}

// ───────────────────────────── groups ─────────────────────────────

const groupById = (accountId: string, id: string) => one<Group>("SELECT * FROM groups_ WHERE id = ? AND account_id = ? AND scim_managed = 1", id, accountId);

function requireGroup(accountId: string, id: string): Group {
  const g = groupById(accountId, id);
  if (!g) throw new ScimError(404, undefined, "Group not found");
  return g;
}

/** The group that marks guests: its members never get a key, so it never gives anyone access. */
export const isGuestGroup = (accountId: string, name: string) => {
  const s = scimSettings(accountId);
  return !!s.guestGroup && same(s.guestGroup, name);
};

/** Members as the identity provider sees them: in the group, or waiting for the bridge. */
const memberIds = (groupId: string) =>
  all<{ id: string }>(
    `SELECT user_id id FROM group_members WHERE group_id = ?1
     UNION SELECT user_id FROM pending_memberships WHERE group_id = ?1
     UNION SELECT invitation_id FROM pending_invitation_memberships WHERE group_id = ?1`,
    groupId,
  ).map((r) => r.id);

function groupResource(req: Request, g: Group, withMembers: boolean) {
  return {
    schemas: [GROUP_SCHEMA],
    id: g.id,
    ...(g.external_id ? { externalId: g.external_id } : {}),
    displayName: g.name,
    ...(withMembers
      ? {
          members: memberIds(g.id).map((id) => {
            const r = findResource(g.account_id, id);
            return { value: id, ...(r ? { display: r.row.email } : {}) };
          }),
        }
      : {}),
    meta: { resourceType: "Group", created: new Date(g.created_at).toISOString(), location: `${appUrl(req)}/scim/v2/Groups/${g.id}` },
  };
}

function makeGuest(accountId: string, invitationId: string) {
  run("UPDATE invitations SET role = 'guest' WHERE id = ? AND account_id = ?", invitationId, accountId);
  // guests can't be in groups; only the marker group keeps them
  for (const p of all<{ group_id: string; name: string }>(
    "SELECT p.group_id, g.name FROM pending_invitation_memberships p JOIN groups_ g ON g.id = p.group_id WHERE p.invitation_id = ?",
    invitationId,
  )) {
    if (!isGuestGroup(accountId, p.name)) run("DELETE FROM pending_invitation_memberships WHERE group_id = ? AND invitation_id = ?", p.group_id, invitationId);
  }
}

function addMember(accountId: string, g: Group, id: string) {
  const r = findResource(accountId, id);
  if (!r) return; // not one of ours (or a service account): nothing to add
  const marker = isGuestGroup(accountId, g.name);
  if (marker && r.kind === "person" && r.row.role !== "guest") {
    throw new ScimError(400, "invalidValue", `${r.row.email} already has a member account, so they can't become a guest.`);
  }
  if (!marker && r.row.role === "guest") {
    throw new ScimError(400, "invalidValue", `${r.row.email} is a guest: guests use one vault and can't be in groups.`);
  }
  const now = Date.now();
  if (r.kind === "invitation") {
    if (marker) makeGuest(accountId, id);
    run("INSERT INTO pending_invitation_memberships (group_id, invitation_id, created_at) VALUES (?,?,?) ON CONFLICT DO NOTHING", g.id, id, now);
    return;
  }
  if (one("SELECT 1 FROM group_members WHERE group_id = ? AND user_id = ?", g.id, id)) return;
  // owners and administrators may hold the key already: they're members at once
  if (!marker && one("SELECT 1 FROM group_keys WHERE group_id = ? AND user_id = ?", g.id, id)) {
    run("INSERT INTO group_members (group_id, user_id) VALUES (?,?) ON CONFLICT DO NOTHING", g.id, id);
    return;
  }
  run("INSERT INTO pending_memberships (group_id, user_id, created_at) VALUES (?,?,?) ON CONFLICT DO NOTHING", g.id, id, now);
}

/** Removals take effect at once: the server can delete a wrapped key, it just can't create one. */
function removeMember(accountId: string, g: Group, id: string) {
  run("DELETE FROM pending_invitation_memberships WHERE group_id = ? AND invitation_id = ?", g.id, id);
  run("DELETE FROM pending_memberships WHERE group_id = ? AND user_id = ?", g.id, id);
  run("DELETE FROM group_members WHERE group_id = ? AND user_id = ?", g.id, id);
  const u = person(accountId, id);
  if (u && !isManager(u.role)) run("DELETE FROM group_keys WHERE group_id = ? AND user_id = ?", g.id, id);
  if (!u && isGuestGroup(accountId, g.name)) run("UPDATE invitations SET role = 'member' WHERE id = ? AND account_id = ? AND accepted_at IS NULL", id, accountId);
}

function setMembers(accountId: string, g: Group, ids: string[]) {
  for (const id of memberIds(g.id)) if (!ids.includes(id)) removeMember(accountId, g, id);
  for (const id of ids) addMember(accountId, g, id);
}

function groupName(accountId: string, v: unknown, exceptId = ""): string {
  const name = str(v, 80);
  if (!name) throw new ScimError(400, "invalidValue", "displayName is required");
  // any group, including built-in ones and groups SCIM doesn't manage
  if (one("SELECT 1 FROM groups_ WHERE account_id = ? AND lower(name) = lower(?) AND id != ?", accountId, name, exceptId)) {
    throw new ScimError(409, "uniqueness", `There's already a group called "${name}"`);
  }
  return name;
}

const refIds = (v: unknown): string[] => (Array.isArray(v) ? v : v ? [v] : []).map((m) => str((m as { value?: unknown })?.value)).filter(Boolean);

type Op = { op?: unknown; path?: unknown; value?: unknown };

function patchOps(b: Record<string, unknown>): { op: "add" | "replace" | "remove"; path: string; value: unknown }[] {
  const ops = (b.Operations ?? b.operations) as Op[] | undefined;
  if (!Array.isArray(ops) || ops.length > 1000) throw new ScimError(400, "invalidSyntax", "Send a PatchOp with Operations");
  return ops.map((o) => {
    const op = String(o.op ?? "").toLowerCase();
    if (op !== "add" && op !== "replace" && op !== "remove") throw new ScimError(400, "invalidSyntax", "Unknown patch operation");
    return { op, path: typeof o.path === "string" ? o.path.replace(`${GROUP_SCHEMA}:`, "") : "", value: o.value };
  });
}

function patchGroup(req: Request, accountId: string, g: Group, b: Record<string, unknown>) {
  tx(() => {
    for (const { op, path, value } of patchOps(b)) {
      const one_ = /^members\[\s*value\s+eq\s+"([^"]*)"\s*\]$/i.exec(path);
      if (one_) {
        if (op === "remove") removeMember(accountId, g, one_[1]);
        continue;
      }
      const attrs: [string, unknown][] = path ? [[path, value]] : Object.entries((value ?? {}) as Record<string, unknown>);
      for (const [key, v] of attrs) {
        const k = key.toLowerCase();
        if (k === "members") {
          if (op === "add") for (const id of refIds(v)) addMember(accountId, g, id);
          else if (op === "replace") setMembers(accountId, g, refIds(v));
          else for (const id of v === undefined ? memberIds(g.id) : refIds(v)) removeMember(accountId, g, id);
        } else if (k === "displayname" && op !== "remove") {
          g.name = groupName(accountId, v, g.id);
          run("UPDATE groups_ SET name = ? WHERE id = ?", g.name, g.id);
        } else if (k === "externalid") {
          run("UPDATE groups_ SET external_id = ? WHERE id = ?", op === "remove" ? null : str(v, 255) || null, g.id);
        }
      }
    }
  });
  logScim(req, accountId, "group.update", { type: "group", id: g.id }, { name: g.name });
}

function createGroup(req: Request, accountId: string, b: Record<string, unknown>): Response {
  const id = newId();
  const name = groupName(accountId, b.displayName);
  tx(() => {
    run(
      "INSERT INTO groups_ (id, account_id, name, description, builtin, created_at, external_id, scim_managed) VALUES (?,?,?,?,0,?,?,1)",
      id, accountId, name, "Managed by your identity provider (SCIM)", Date.now(), str(b.externalId, 255) || null,
    );
    for (const m of refIds(b.members)) addMember(accountId, requireGroup(accountId, id), m);
  });
  logScim(req, accountId, "group.create", { type: "group", id }, { name });
  const res = groupResource(req, requireGroup(accountId, id), true);
  return scimJson(res, 201, { location: res.meta.location });
}

// ───────────────────────────── lists, filters, discovery ─────────────────────────────

function parseFilter(filter: string | null, allowed: string[]): { attr: string; value: string } | null {
  if (!filter) return null;
  const m = /^\s*([A-Za-z.]+)\s+eq\s+("(?:[^"\\]|\\.)*")\s*$/i.exec(filter);
  const attr = m && allowed.find((a) => a.toLowerCase() === m[1].toLowerCase());
  if (!m || !attr) throw new ScimError(400, "invalidFilter", `Only "attribute eq \\"value\\"" filters are supported, on ${allowed.join(", ")}`);
  let value: string;
  try {
    value = JSON.parse(m[2]) as string;
  } catch {
    throw new ScimError(400, "invalidFilter", "Invalid filter value");
  }
  return { attr, value };
}

function page<T>(url: URL, rows: T[], render: (r: T) => unknown) {
  const start = Math.max(1, Math.trunc(Number(url.searchParams.get("startIndex") ?? 1)) || 1);
  const raw = url.searchParams.get("count");
  const count = raw === null ? 100 : Math.min(MAX_PAGE, Math.max(0, Math.trunc(Number(raw)) || 0));
  const slice = rows.slice(start - 1, start - 1 + count);
  return scimJson({ schemas: [LIST_SCHEMA], totalResults: rows.length, startIndex: start, itemsPerPage: slice.length, Resources: slice.map(render) });
}

function listUsers(req: Request, url: URL, accountId: string) {
  const f = parseFilter(url.searchParams.get("filter"), ["userName", "externalId", "displayName", "id", "emails.value"]);
  let rows: Resource[] = [
    ...all<Person>("SELECT * FROM users WHERE account_id = ? AND kind = 'person' ORDER BY created_at, id", accountId).map((row): Resource => ({ kind: "person", row })),
    ...all<InvitationRow>("SELECT * FROM invitations WHERE account_id = ? AND accepted_at IS NULL AND scim_name IS NOT NULL ORDER BY created_at, id", accountId).map(
      (row): Resource => ({ kind: "invitation", row }),
    ),
  ];
  if (f) {
    rows = rows.filter((r) => {
      if (f.attr === "externalId") return r.row.external_id === f.value;
      if (f.attr === "id") return r.row.id === f.value;
      if (f.attr === "displayName") return same(r.kind === "person" ? r.row.name : r.row.scim_name || r.row.email, f.value);
      return same(r.row.email, f.value);
    });
  }
  return page(url, rows, (r) => userResource(req, r));
}

const excludesMembers = (url: URL) => (url.searchParams.get("excludedAttributes") ?? "").toLowerCase().split(",").includes("members");

function listGroups(req: Request, url: URL, accountId: string) {
  const f = parseFilter(url.searchParams.get("filter"), ["displayName", "externalId", "id"]);
  let rows = all<Group>("SELECT * FROM groups_ WHERE account_id = ? AND scim_managed = 1 ORDER BY created_at, id", accountId);
  if (f) rows = rows.filter((g) => (f.attr === "displayName" ? same(g.name, f.value) : f.attr === "externalId" ? g.external_id === f.value : g.id === f.value));
  return page(url, rows, (g) => groupResource(req, g, !excludesMembers(url)));
}

const attr = (name: string, type = "string", extra: Record<string, unknown> = {}) => ({
  name, type, multiValued: false, required: false, caseExact: false, mutability: "readWrite", returned: "default", uniqueness: "none", ...extra,
});

const SCHEMAS = [
  {
    id: USER_SCHEMA,
    name: "User",
    description: "A person in the account, or a pending invitation",
    attributes: [
      attr("userName", "string", { required: true, mutability: "immutable", uniqueness: "server", description: "Email address" }),
      attr("name", "complex", { subAttributes: [attr("formatted"), attr("givenName"), attr("familyName")] }),
      attr("displayName"),
      attr("userType"),
      attr("active", "boolean"),
      attr("emails", "complex", { multiValued: true, mutability: "readOnly", subAttributes: [attr("value"), attr("type"), attr("primary", "boolean")] }),
      attr("groups", "complex", { multiValued: true, mutability: "readOnly", subAttributes: [attr("value"), attr("display")] }),
    ],
  },
  {
    id: GROUP_SCHEMA,
    name: "Group",
    description: "A group managed by the identity provider",
    attributes: [
      attr("displayName", "string", { required: true, uniqueness: "server" }),
      attr("members", "complex", { multiValued: true, subAttributes: [attr("value"), attr("display", "string", { mutability: "readOnly" })] }),
    ],
  },
];

const RESOURCE_TYPES = [
  { id: "User", name: "User", endpoint: "/Users", schema: USER_SCHEMA },
  { id: "Group", name: "Group", endpoint: "/Groups", schema: GROUP_SCHEMA },
];

function discovery(kind: string, id: string | undefined): Response | null {
  if (kind === "serviceproviderconfig" && !id) {
    return scimJson({
      schemas: ["urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig"],
      patch: { supported: true },
      bulk: { supported: false, maxOperations: 0, maxPayloadSize: 0 },
      filter: { supported: true, maxResults: MAX_PAGE },
      changePassword: { supported: false },
      sort: { supported: false },
      etag: { supported: false },
      authenticationSchemes: [{ type: "oauthbearertoken", name: "OAuth Bearer Token", description: "A SCIM token from Admin console → Integrations", primary: true }],
    });
  }
  const list = kind === "resourcetypes" ? RESOURCE_TYPES.map((r) => ({ schemas: ["urn:ietf:params:scim:schemas:core:2.0:ResourceType"], ...r })) : kind === "schemas" ? SCHEMAS : null;
  if (!list) return null;
  if (id) {
    const found = list.find((x) => x.id === id);
    return found ? scimJson(found) : scimError(404, "Not found");
  }
  return scimJson({ schemas: [LIST_SCHEMA], totalResults: list.length, startIndex: 1, itemsPerPage: list.length, Resources: list });
}

// ───────────────────────────── dispatch (/scim/v2/…) ─────────────────────────────

export async function handleScim(req: Request, token: ScimTokenRow, path: string[]): Promise<Response> {
  const accountId = token.account_id;
  const url = new URL(req.url);
  const [kind = "", id, extra] = path;
  const what = kind.toLowerCase();
  const method = req.method;
  if (extra !== undefined) throw new ScimError(404, undefined, "Unknown endpoint");
  if (method === "GET") {
    const d = discovery(what, id);
    if (d) return d;
  }
  if (what !== "users" && what !== "groups") throw new ScimError(404, undefined, "Unknown endpoint");

  const payload = async () => {
    const text = await req.text();
    if (text.length > 1_000_000) throw new ScimError(413, "tooMany", "Request too large");
    try {
      const b = JSON.parse(text);
      if (!b || typeof b !== "object" || Array.isArray(b)) throw new Error();
      return b as Record<string, unknown>;
    } catch {
      throw new ScimError(400, "invalidSyntax", "The request body isn't a JSON object");
    }
  };

  if (what === "users") {
    if (!id) {
      if (method === "GET") return listUsers(req, url, accountId);
      if (method === "POST") return createUser(req, accountId, token.id, await payload());
    } else {
      if (method === "GET") return scimJson(userResource(req, requireResource(accountId, id)));
      if (method === "PUT" || method === "PATCH") {
        const b = await payload();
        const r = requireResource(accountId, id);
        const changes: UserChanges = {};
        if (method === "PUT") readUser(b, changes);
        else {
          for (const o of patchOps(b)) {
            if (o.op === "remove") {
              if (o.path.toLowerCase() === "externalid") changes.externalId = "";
            } else if (o.path) setUserAttribute(changes, o.path, o.value);
            else readUser((o.value ?? {}) as Record<string, unknown>, changes);
          }
        }
        await updateUser(req, accountId, r, changes);
        return scimJson(userResource(req, requireResource(accountId, id)));
      }
      if (method === "DELETE") {
        removeUser(req, accountId, requireResource(accountId, id));
        return new Response(null, { status: 204 });
      }
    }
  } else {
    if (!id) {
      if (method === "GET") return listGroups(req, url, accountId);
      if (method === "POST") return createGroup(req, accountId, await payload());
    } else {
      const respond = () => scimJson(groupResource(req, requireGroup(accountId, id), !excludesMembers(url)));
      if (method === "GET") return respond();
      if (method === "PATCH") {
        const b = await payload();
        patchGroup(req, accountId, requireGroup(accountId, id), b);
        return respond();
      }
      if (method === "PUT") {
        const b = await payload();
        const g = requireGroup(accountId, id);
        tx(() => {
          if (b.displayName !== undefined) {
            g.name = groupName(accountId, b.displayName, id);
            run("UPDATE groups_ SET name = ? WHERE id = ?", g.name, id);
          }
          if (b.externalId !== undefined) run("UPDATE groups_ SET external_id = ? WHERE id = ?", str(b.externalId, 255) || null, id);
          setMembers(accountId, g, refIds(b.members));
        });
        logScim(req, accountId, "group.update", { type: "group", id }, { name: g.name });
        return respond();
      }
      if (method === "DELETE") {
        const g = requireGroup(accountId, id);
        run("DELETE FROM groups_ WHERE id = ?", id);
        logScim(req, accountId, "group.delete", { type: "group", id }, { name: g.name });
        return new Response(null, { status: 204 });
      }
    }
  }
  return scimError(405, "Method not allowed");
}

// ───────────────────────────── sign-up from a SCIM invitation ─────────────────────────────

/** Call inside the sign-up transaction: refuses deactivated invitations and keeps the SCIM id as the user id. */
export function scimUserId(invitationId: string, fallback: string): string {
  const i = one<InvitationRow>("SELECT * FROM invitations WHERE id = ?", invitationId);
  if (i?.scim_suspended) throw new HttpError(410, "invite_used", "This invitation is no longer valid");
  return i && i.scim_name !== null ? i.id : fallback;
}

/** After the user row exists: remember where they came from and turn their invitation memberships into pending ones. */
export function scimJoined(invitationId: string, userId: string) {
  const i = one<InvitationRow>("SELECT * FROM invitations WHERE id = ?", invitationId);
  if (!i || i.scim_name === null) return;
  run("UPDATE users SET scim_provisioned = 1, external_id = ? WHERE id = ?", i.external_id, userId);
  run(
    "INSERT INTO pending_memberships (group_id, user_id, created_at) SELECT group_id, ?, created_at FROM pending_invitation_memberships WHERE invitation_id = ? ON CONFLICT DO NOTHING",
    userId, i.id,
  );
  run("DELETE FROM pending_invitation_memberships WHERE invitation_id = ?", i.id);
}

// ───────────────────────────── the bridge ─────────────────────────────

const publicKeyOf = (keyset: string) => (JSON.parse(keyset) as { publicKey: PublicKeyJwk }).publicKey;

export function scimPending(accountId: string, bridgeId: string): ScimPending {
  const people = all<Person>("SELECT * FROM users WHERE account_id = ? AND kind = 'person'", accountId);
  const byId = new Map(people.map((u) => [u.id, u]));
  const managers = people.filter((u) => isManager(u.role) && u.state === "active");
  const groups = all<Group>("SELECT * FROM groups_ WHERE account_id = ? AND scim_managed = 1 ORDER BY created_at, id", accountId).filter((g) => !isGuestGroup(accountId, g.name));
  const wraps: ScimPending["wraps"] = [];
  const out: ScimPending["groups"] = [];
  for (const g of groups) {
    const keys = all<{ user_id: string; enc_group_key: string }>("SELECT user_id, enc_group_key FROM group_keys WHERE group_id = ?", g.id);
    out.push({ id: g.id, name: g.name, publicKey: g.public_key ? JSON.parse(g.public_key) : null, myEncGroupKey: keys.find((k) => k.user_id === bridgeId)?.enc_group_key ?? null });
    const holders = new Set(keys.map((k) => k.user_id));
    const wanted = new Set(
      all<{ user_id: string }>("SELECT user_id FROM pending_memberships WHERE group_id = ?1 UNION SELECT user_id FROM group_members WHERE group_id = ?1", g.id).map((r) => r.user_id),
    );
    for (const m of managers) wanted.add(m.id);
    const pending = new Set(all<{ user_id: string }>("SELECT user_id FROM pending_memberships WHERE group_id = ?", g.id).map((r) => r.user_id));
    for (const id of wanted) {
      const u = byId.get(id);
      if (!u || u.role === "guest" || (u.state !== "active" && u.state !== "invited")) continue;
      // people an administrator invited are the administrator's to confirm
      if (u.state === "invited" && !u.scim_provisioned) continue;
      if (holders.has(id) && !pending.has(id)) continue;
      wraps.push({ groupId: g.id, userId: id, publicKey: publicKeyOf(u.keyset) });
    }
  }
  return {
    confirm: people
      .filter((u) => u.state === "invited" && u.scim_provisioned)
      .map((u) => ({ userId: u.id, email: u.email, name: u.name, role: u.role as UserRole, publicKey: publicKeyOf(u.keyset) })),
    groups: out,
    wraps,
    managers: managers.map((u) => ({ userId: u.id, publicKey: publicKeyOf(u.keyset) })),
  };
}

export function scimAdminInfo(accountId: string): ScimAdminInfo {
  const tokens = all<ScimTokenRow & { creator: string | null }>(
    "SELECT t.*, u.name creator FROM scim_tokens t LEFT JOIN users u ON u.id = t.created_by WHERE t.account_id = ? ORDER BY t.created_at DESC",
    accountId,
  ).map(toScimTokenInfo);
  const bridges = all<{ id: string; name: string; email: string; keyset: string; created_at: number; last_auth_at: number | null }>(
    "SELECT id, name, email, keyset, created_at, last_auth_at FROM users WHERE account_id = ? AND kind = 'service' AND role = ? ORDER BY created_at DESC",
    accountId, PROVISIONER_ROLE,
  ).map((b) => ({ id: b.id, name: b.name, email: b.email, publicKey: publicKeyOf(b.keyset), createdAt: b.created_at, lastAuthAt: b.last_auth_at }));
  const n = (sql: string) => one<{ n: number }>(sql, accountId)!.n;
  return {
    settings: scimSettings(accountId),
    tokens,
    bridges,
    stats: {
      invited: n("SELECT COUNT(*) n FROM invitations WHERE account_id = ? AND accepted_at IS NULL AND scim_name IS NOT NULL"),
      awaitingConfirmation: n("SELECT COUNT(*) n FROM users WHERE account_id = ? AND state = 'invited' AND scim_provisioned = 1"),
      groups: n("SELECT COUNT(*) n FROM groups_ WHERE account_id = ? AND scim_managed = 1"),
      pendingMemberships: n("SELECT COUNT(*) n FROM pending_memberships p JOIN groups_ g ON g.id = p.group_id WHERE g.account_id = ?"),
    },
  };
}

type WrappedKey = { userId: string; encGroupKey: string };

/**
 * The bridge confirms someone who signed up from a SCIM invitation. It can't grant vaults, and only gives keys of
 * SCIM groups the identity provider put them in (a removal that raced with the bridge wins).
 */
export function provisionerConfirm(req: Request, accountId: string, bridgeId: string, userId: string, b: { grants?: unknown[]; groupKeys?: { groupId: string; encGroupKey: string }[] }) {
  const u = person(accountId, userId);
  if (!u) throw new HttpError(404, "not_found", "Person not found");
  if (u.state !== "invited") throw new HttpError(409, "not_pending", "This person is already confirmed");
  if (!u.scim_provisioned || isManager(u.role)) throw new HttpError(403, "forbidden", "The bridge only confirms people your identity provider invited");
  if (b.grants?.length) throw new HttpError(403, "forbidden", "The bridge can't give anyone vaults directly");
  if (u.role === "guest" && b.groupKeys?.length) throw new HttpError(400, "guest_single_vault", "Guests get access to one vault and can't be in groups.");
  let groups = 0;
  tx(() => {
    for (const k of b.groupKeys ?? []) {
      if (!k?.encGroupKey || !one("SELECT 1 FROM pending_memberships p JOIN groups_ g ON g.id = p.group_id WHERE p.group_id = ? AND p.user_id = ? AND g.scim_managed = 1", k.groupId, userId)) continue;
      applyMembership(k.groupId, userId, k.encGroupKey);
      groups++;
    }
    run("UPDATE users SET state = 'active' WHERE id = ?", userId);
  });
  logActivity(req, accountId, bridgeId, "scim.member.confirm", { type: "user", id: userId }, { email: u.email, groups });
}

function applyMembership(groupId: string, userId: string, encGroupKey: string) {
  needWrappedKey(encGroupKey, "Invalid group key");
  run("INSERT INTO group_members (group_id, user_id) VALUES (?,?) ON CONFLICT DO NOTHING", groupId, userId);
  run("INSERT INTO group_keys (group_id, user_id, enc_group_key) VALUES (?,?,?) ON CONFLICT DO NOTHING", groupId, userId, encGroupKey);
  run("DELETE FROM pending_memberships WHERE group_id = ? AND user_id = ?", groupId, userId);
}

function requireBridgeGroup(accountId: string, groupId: string): Group {
  const g = groupById(accountId, groupId);
  if (!g || isGuestGroup(accountId, g.name)) throw new HttpError(403, "forbidden", "The bridge only manages SCIM groups");
  return g;
}

/** A new SCIM group gets its keypair; the group key can go to the bridge and to owners and administrators only. */
export function provisionerGroupKeys(req: Request, accountId: string, bridgeId: string, groupId: string, keys: WrappedKey[] | undefined) {
  requireBridgeGroup(accountId, groupId);
  for (const k of keys ?? []) {
    const u = k.userId === bridgeId ? null : person(accountId, k.userId);
    if (k.userId !== bridgeId && (!u || !isManager(u.role))) throw new HttpError(403, "forbidden", "A new group's key goes to the bridge, owners and administrators");
  }
  if (!keys?.some((k) => k.userId === bridgeId)) throw new HttpError(400, "invalid", "The bridge has to hold the group key");
  logActivity(req, accountId, bridgeId, "scim.group.keys", { type: "group", id: groupId });
}

/**
 * The bridge wraps a group key for people who should have it: memberships the identity provider asked for, and
 * members, owners and administrators who are missing the key. Anything else (e.g. someone removed meanwhile) is
 * skipped, and existing keys are never replaced.
 */
export function provisionerMemberships(req: Request, accountId: string, bridgeId: string, groupId: string, keys: WrappedKey[]) {
  requireBridgeGroup(accountId, groupId);
  tx(() => {
    for (const k of keys) {
      const u = person(accountId, k.userId);
      // people waiting for confirmation get their keys when they're confirmed
      if (!u || !k.encGroupKey || u.role === "guest" || u.state !== "active") continue;
      const pending = one("SELECT 1 FROM pending_memberships WHERE group_id = ? AND user_id = ?", groupId, u.id);
      if (pending) applyMembership(groupId, u.id, k.encGroupKey);
      else if (isManager(u.role) || one("SELECT 1 FROM group_members WHERE group_id = ? AND user_id = ?", groupId, u.id)) {
        run("INSERT INTO group_keys (group_id, user_id, enc_group_key) VALUES (?,?,?) ON CONFLICT DO NOTHING", groupId, u.id, needWrappedKey(k.encGroupKey, "Invalid group key"));
      } else continue;
      logActivity(req, accountId, bridgeId, "scim.member.group", { type: "group", id: groupId }, { userId: u.id, email: u.email });
    }
  });
}
