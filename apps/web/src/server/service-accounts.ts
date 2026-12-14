import "server-only";
import { PROVISIONER_ROLE } from "@openpassword/core/scim";
import { hasPermission, msg, type Keyset } from "@openpassword/core";
import { recentActivity } from "./admin";
import { validateKeyset, validateSrpSetup } from "./auth";
import { all, one, run, tx } from "./db";
import { HttpError, type UserRow } from "./http";
import { needWrappedKey } from "./keys";
import { effectiveAccess, rowPermissions } from "./vaults";
import type { ServiceAccount, ServiceAccountDetail, ServiceAccountRotation } from "@/lib/service-account-types";

/*
 * Service accounts (docs/service-accounts.md). The server never has a service account's password, Secret Key or
 * private key, so it can only replace what it checks sign-ins against and what's wrapped to the public key, using
 * material made by someone else: an administrator's browser (new keys) or the token holder (same keys).
 */

const MAX_LIFETIME = 10 * 365 * 864e5;

interface ListRow {
  id: string;
  name: string;
  email: string;
  role: string;
  created_at: number;
  last_auth_at: number | null;
  token_expires_at: number | null;
  token_rotated_at: number | null;
  vaults: number;
  last_seen_at: number | null;
}

/** The account's service accounts (without the SCIM bridge's), or just the one with this id (the bridge's too). */
export function listServiceAccounts(accountId: string, id?: string): ServiceAccount[] {
  return all<ListRow>(
    `SELECT u.id, u.name, u.email, u.role, u.created_at, u.last_auth_at, u.token_expires_at, u.token_rotated_at,
            (SELECT COUNT(*) FROM vault_access a WHERE a.user_id = u.id) vaults,
            (SELECT MAX(s.last_seen_at) FROM sessions s WHERE s.user_id = u.id) last_seen_at
       FROM users u WHERE u.account_id = ? AND u.kind = 'service' AND ${id ? "u.id = ?" : "u.role != 'provisioner'"} ORDER BY u.created_at DESC`,
    ...(id ? [accountId, id] : [accountId]),
  ).map((r) => ({
    id: r.id,
    name: r.name,
    email: r.email,
    createdAt: r.created_at,
    lastAuthAt: r.last_auth_at,
    vaults: r.vaults,
    provisioner: r.role === PROVISIONER_ROLE,
    expiresAt: r.token_expires_at,
    rotatedAt: r.token_rotated_at,
    // a token keeps a session between commands, so requests can be much newer than the last sign-in
    lastUsedAt: Math.max(r.last_auth_at ?? 0, r.last_seen_at ?? 0) || null,
  }));
}

export function serviceAccount(accountId: string, id: string): UserRow {
  const u = one<UserRow>("SELECT * FROM users WHERE id = ? AND account_id = ? AND kind = 'service'", id, accountId);
  if (!u) throw new HttpError(404, "not_found", msg("Not found"));
  return u;
}

/** The SCIM bridge holds group keys, so only owners make, change or rotate it (docs/scim.md). */
export function assertMayManage(actor: UserRow, sa: UserRow) {
  if (sa.role === PROVISIONER_ROLE && actor.role !== "owner") throw new HttpError(403, "forbidden", msg("Only owners can manage the SCIM bridge account"));
}

/** An expiry date from a request: null for none, else a time in the future. */
export function parseExpiry(v: unknown): number | null {
  if (v === null || v === undefined) return null;
  const now = Date.now();
  if (typeof v !== "number" || !Number.isInteger(v) || v <= now || v > now + MAX_LIFETIME) {
    throw new HttpError(400, "invalid_expiry", msg("Choose an expiry date in the future, at most ten years from now."));
  }
  return v;
}

const directGrants = (saId: string) =>
  all<{ vault_id: string; permission: string; permissions: number | null; type: string; enc_attrs: string }>(
    `SELECT a.vault_id, a.permission, a.permissions, v.type, v.enc_attrs FROM vault_access a JOIN vaults v ON v.id = a.vault_id WHERE a.user_id = ? ORDER BY v.created_at`,
    saId,
  );

const heldGroupKeys = (saId: string) =>
  all<{ group_id: string; name: string }>("SELECT k.group_id, g.name FROM group_keys k JOIN groups_ g ON g.id = k.group_id WHERE k.user_id = ? ORDER BY g.name", saId);

/** Does `actor` have everything `mask` gives in this vault? Rotating hands them a token with that access. */
function covers(actorId: string, vaultId: string, mask: number): boolean {
  const mine = effectiveAccess(actorId, vaultId)?.permissions ?? 0;
  return hasPermission(mine, "view_items") && (mine & mask) === mask;
}

const holdsGroupKey = (userId: string, groupId: string) => !!one("SELECT 1 FROM group_keys WHERE group_id = ? AND user_id = ?", groupId, userId);

export function serviceAccountDetail(actor: UserRow, accountId: string, id: string): ServiceAccountDetail {
  const sa = serviceAccount(accountId, id);
  const now = Date.now();
  const since = now - 30 * 864e5;
  return {
    account: listServiceAccounts(accountId, id)[0],
    publicKey: (JSON.parse(sa.keyset) as Keyset).publicKey,
    vaults: directGrants(id).map((g) => {
      const permissions = rowPermissions(g);
      return { vaultId: g.vault_id, type: g.type, permissions, rotatable: covers(actor.id, g.vault_id, permissions) };
    }),
    groups: heldGroupKeys(id).map((g) => ({ groupId: g.group_id, name: g.name, rotatable: holdsGroupKey(actor.id, g.group_id) })),
    sessions: all<{ device_name: string; ip: string | null; created_at: number; last_seen_at: number }>(
      "SELECT device_name, ip, created_at, last_seen_at FROM sessions WHERE user_id = ? AND expires_at > ? ORDER BY last_seen_at DESC LIMIT 20",
      id,
      now,
    ).map((s) => ({ deviceName: s.device_name, ip: s.ip, createdAt: s.created_at, lastSeenAt: s.last_seen_at })),
    activity: recentActivity(accountId, { userId: id, limit: 30 }),
    usage: all<{ item_id: string; vault_id: string; action: string; field: string | null; ip: string | null; created_at: number }>(
      "SELECT item_id, vault_id, action, field, ip, created_at FROM item_usage WHERE account_id = ? AND user_id = ? ORDER BY created_at DESC LIMIT 30",
      accountId,
      id,
    ).map((u) => ({ itemId: u.item_id, vaultId: u.vault_id, action: u.action as ServiceAccountDetail["usage"][number]["action"], field: u.field, ip: u.ip, at: u.created_at })),
    usageLast30Days: one<{ n: number }>("SELECT COUNT(*) n FROM item_usage WHERE account_id = ? AND user_id = ? AND created_at >= ?", accountId, id, since)!.n,
  };
}

/**
 * Ends every session of a service account and removes anything that would let whoever had the old token back in, or
 * keep them out of reach of a new one: second factors, recovery codes, emergency contacts, devices and passkeys.
 */
function shutOldWaysIn(userId: string) {
  run("DELETE FROM sessions WHERE user_id = ?", userId);
  for (const table of ["mfa_challenges", "webauthn_credentials", "webauthn_challenges", "account_passkeys", "passkey_challenges", "duo_transactions", "devices", "recovery_codes", "recovery_code_attempts", "account_resets", "recovery_keys"]) {
    run(`DELETE FROM ${table} WHERE user_id = ?`, userId);
  }
  run("DELETE FROM emergency_grants WHERE grantor_id = ?", userId);
  run(
    `UPDATE users SET mfa_secret = NULL, mfa_pending_secret = NULL, mfa_enabled_at = NULL, mfa_recovery = '[]', mfa_last_counter = 0,
       recovery_enc_sym_key = NULL, recovery_token_hash = NULL, recovery_started_at = NULL, travel_mode = CASE WHEN travel_managed = 1 THEN travel_mode ELSE 0 END WHERE id = ?`,
    userId,
  );
}

/**
 * New keys for a service account, made in an administrator's browser. Every vault key and group key the account
 * holds must come wrapped to the new public key, from someone who holds them: the server can't do it, and leaving
 * one out would silently take access away.
 */
export function rotateWithNewKeys(actor: UserRow, accountId: string, id: string, b: ServiceAccountRotation) {
  const sa = serviceAccount(accountId, id);
  assertMayManage(actor, sa);
  if (sa.role !== "member" && sa.role !== PROVISIONER_ROLE) throw new HttpError(409, "role", msg("Only member service accounts and the SCIM bridge can be rotated."));
  validateSrpSetup(b);
  const keyset = validateKeyset(b.keyset);
  if (!Array.isArray(b.vaultKeys) || !Array.isArray(b.groupKeys)) throw new HttpError(400, "invalid", msg("Invalid request"));
  const vaultKeys = new Map(b.vaultKeys.map((k) => [String(k?.vaultId), needWrappedKey(k?.encVaultKey, "Invalid grant")]));
  const groupKeys = new Map(b.groupKeys.map((k) => [String(k?.groupId), needWrappedKey(k?.encGroupKey, "Invalid group key")]));
  const expiresAt = b.expiresAt === undefined ? (sa.token_expires_at ?? null) : parseExpiry(b.expiresAt);
  if (expiresAt !== null && expiresAt <= Date.now()) throw new HttpError(400, "invalid_expiry", msg("The token has expired. Choose a new expiry date, or none."));

  return tx(() => {
    const grants = directGrants(id);
    const groups = heldGroupKeys(id);
    const blockedVaults = grants.filter((g) => !covers(actor.id, g.vault_id, rowPermissions(g))).map((g) => g.vault_id);
    const blockedGroups = groups.filter((g) => !holdsGroupKey(actor.id, g.group_id)).map((g) => g.name);
    if (blockedVaults.length || blockedGroups.length) {
      throw new HttpError(403, "cant_rewrap", msg("This token can't be rotated by you: the service account has access that you don't. Ask someone who has that access, or remove it from the service account first."), {
        extra: { vaults: blockedVaults, groups: blockedGroups },
      });
    }
    // exactly what it has now: access changed since the browser prepared the request
    if (grants.length !== vaultKeys.size || groups.length !== groupKeys.size || grants.some((g) => !vaultKeys.has(g.vault_id)) || groups.some((g) => !groupKeys.has(g.group_id))) {
      throw new HttpError(409, "access_changed", msg("The service account's access changed in the meantime. Nothing was rotated — try again."));
    }
    for (const g of grants) run("UPDATE vault_access SET enc_vault_key = ? WHERE vault_id = ? AND user_id = ?", vaultKeys.get(g.vault_id)!, g.vault_id, id);
    for (const g of groups) run("UPDATE group_keys SET enc_group_key = ? WHERE group_id = ? AND user_id = ?", groupKeys.get(g.group_id)!, g.group_id, id);
    // encrypted with the old account key, so nothing could read them again
    run("DELETE FROM collections WHERE user_id = ?", id);
    run(
      "UPDATE users SET salt = ?, iterations = ?, srp_verifier = ?, keyset = ?, token_expires_at = ?, token_rotated_at = ?, credential_stamp = NULL, credential_history = '[]' WHERE id = ?",
      b.salt, b.iterations, b.verifier.toLowerCase(), JSON.stringify(keyset), expiresAt, Date.now(), id,
    );
    shutOldWaysIn(id);
    return { vaults: grants.length, groups: groups.length };
  });
}

/**
 * The token holder's own rotation: a new password and Secret Key around the same keys. The expiry date stays, so a
 * leaked token can't be used to outlive it.
 */
export function rotateOwnCredentials(user: UserRow, b: { salt: string; iterations: number; verifier: string; encSymKey: { iv: string; ct: string } }) {
  validateSrpSetup(b);
  if (typeof b.encSymKey?.iv !== "string" || typeof b.encSymKey.ct !== "string" || b.encSymKey.ct.length > 1000) throw new HttpError(400, "invalid", msg("Invalid request"));
  const keyset = { ...(JSON.parse(user.keyset) as Keyset), encSymKey: { iv: b.encSymKey.iv, ct: b.encSymKey.ct } };
  tx(() => {
    run(
      "UPDATE users SET salt = ?, iterations = ?, srp_verifier = ?, keyset = ?, token_rotated_at = ?, credential_stamp = NULL, credential_history = '[]' WHERE id = ?",
      b.salt, b.iterations, b.verifier.toLowerCase(), JSON.stringify(keyset), Date.now(), user.id,
    );
    shutOldWaysIn(user.id);
  });
}

/** Ways into an account that only make sense for a person. */
export function refuseServiceAccount(user: Pick<UserRow, "kind">) {
  if (user.kind === "service") throw new HttpError(403, "service_account", msg("Service accounts can't do this."));
}
