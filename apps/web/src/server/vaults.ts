import "server-only";
import {
  ALL_PERMISSIONS,
  fromLegacyPermission,
  hasPermission,
  isPermissionName,
  legacyPermission,
  normalizePermissions,
  permissionInfo,
  type ItemRecord,
  type VaultPermission,
  type VaultPermissionName,
  type VaultRecord,
} from "@openpassword/core";
import { all, one } from "./db";
import { HttpError } from "./http";
import { msg } from "@openpassword/core";

export interface VaultRow {
  id: string;
  account_id: string;
  type: string;
  enc_attrs: string;
  travel_safe: number;
  recovery_enc_key: string | null;
  created_by: string | null;
  created_at: number;
  updated_at: number;
}

export interface AccessRow {
  vault_id: string;
  user_id: string;
  enc_vault_key: string;
  permission: VaultPermission;
  /** PERM bitmask; null in rows written by code from before granular permissions (read from `permission`) */
  permissions: number | null;
  granted_at: number;
}

export const isPermission = (p: unknown): p is VaultPermission => p === "view" || p === "edit" || p === "manage";

/** The permissions a grant row holds. */
export const rowPermissions = (r: { permissions?: number | null; permission?: string | null }): number =>
  typeof r.permissions === "number" ? normalizePermissions(r.permissions) : fromLegacyPermission(r.permission);

/** SQL expression for a grant row's bitmask (rows from older code only have `permission`). */
export const PERMS_SQL = (alias: string) =>
  `COALESCE(${alias}.permissions, CASE ${alias}.permission WHEN 'manage' THEN 4095 WHEN 'edit' THEN 2047 ELSE 97 END)`;

/**
 * The permissions a grant request asks for: `permissions` (bitmask) from current apps, or `permission`
 * (view/edit/manage) from older ones. Normalized (requirements added); 400 when it grants nothing.
 */
export function grantPermissions(b: { permissions?: unknown; permission?: unknown }): { mask: number; legacy: VaultPermission } {
  let mask: number;
  if (b.permissions !== undefined && b.permissions !== null) {
    if (typeof b.permissions !== "number" || !Number.isInteger(b.permissions) || b.permissions <= 0 || b.permissions > ALL_PERMISSIONS) {
      throw new HttpError(400, "invalid", "Invalid permissions");
    }
    mask = normalizePermissions(b.permissions);
  } else if (isPermission(b.permission)) mask = fromLegacyPermission(b.permission);
  else throw new HttpError(400, "invalid", "Invalid grant");
  if (!mask) throw new HttpError(400, "invalid", msg("A grant needs at least View items"));
  return { mask, legacy: legacyPermission(mask) };
}

interface GroupGrant {
  group_id: string;
  enc_vault_key: string;
  permission: VaultPermission;
  permissions: number | null;
  enc_group_key: string;
  enc_private_key: string;
}

/** How a user can open a vault: directly, or through a group whose key they hold. */
export interface EffectiveAccess {
  /** union of the direct grant and every group grant */
  permissions: number;
  /** the closest earlier level, for older apps */
  permission: VaultPermission;
  encVaultKey: string;
  via?: VaultRecord["via"];
  direct: boolean;
}

export function effectiveAccess(userId: string, vaultId: string): EffectiveAccess | null {
  const direct = one<AccessRow>("SELECT * FROM vault_access WHERE vault_id = ? AND user_id = ?", vaultId, userId);
  const groups = all<GroupGrant>(
    `SELECT vga.group_id, vga.enc_vault_key, vga.permission, vga.permissions, gk.enc_group_key, g.enc_private_key
       FROM vault_group_access vga
       JOIN group_members gm ON gm.group_id = vga.group_id AND gm.user_id = ?
       JOIN group_keys gk ON gk.group_id = vga.group_id AND gk.user_id = ?
       JOIN groups_ g ON g.id = vga.group_id
      WHERE vga.vault_id = ? AND g.enc_private_key IS NOT NULL`,
    userId,
    userId,
    vaultId,
  );
  if (!direct && !groups.length) return null;
  let permissions = direct ? rowPermissions(direct) : 0;
  for (const gr of groups) permissions |= rowPermissions(gr);
  if (direct) return { permissions, permission: legacyPermission(permissions), encVaultKey: direct.enc_vault_key, direct: true };
  const gr = groups[0];
  return {
    permissions,
    permission: legacyPermission(permissions),
    encVaultKey: gr.enc_vault_key,
    via: { groupId: gr.group_id, encGroupKey: gr.enc_group_key, groupEncPrivateKey: JSON.parse(gr.enc_private_key) },
    direct: false,
  };
}

function travelHidden(userId: string, vault: VaultRow): boolean {
  if (vault.travel_safe) return false;
  return !!one<{ t: number }>("SELECT travel_mode t FROM users WHERE id = ?", userId)?.t;
}

/** The earlier levels as permission sets, for older call sites. */
const LEVEL: Record<VaultPermission, VaultPermissionName[]> = { view: ["view_items"], edit: ["edit_items"], manage: ["manage_vault"] };

/**
 * The vault and my access to it. 404 when I can't open it (or Travel Mode hides it); 403 when I can open it but
 * lack any of `need` (permission names, or one of the earlier levels).
 */
export function vaultAccess(userId: string, vaultId: string, need: VaultPermission | VaultPermissionName | VaultPermissionName[] = "view_items"): { vault: VaultRow; access: EffectiveAccess } {
  const vault = one<VaultRow>("SELECT * FROM vaults WHERE id = ?", vaultId);
  const access = vault ? effectiveAccess(userId, vaultId) : null;
  if (!vault || !access || travelHidden(userId, vault)) throw new HttpError(404, "not_found", msg("Vault not found"));
  const names = Array.isArray(need) ? need : isPermission(need) ? LEVEL[need] : [need];
  requirePermissions(access.permissions, names);
  return { vault, access };
}

/** 403 naming the first missing permission. */
export function requirePermissions(mask: number, names: VaultPermissionName[]) {
  for (const n of names) {
    if (!isPermissionName(n) || !hasPermission(mask, n)) {
      const label = isPermissionName(n) ? permissionInfo(n).label : n;
      throw new HttpError(403, "forbidden", `You don't have permission to do that in this vault (needs “${label}”).`, { extra: { permission: n } });
    }
  }
}

/** Distinct people who can open the vault, directly or through a group. */
export function memberCount(vaultId: string): number {
  return one<{ n: number }>(
    `SELECT COUNT(*) n FROM (
       SELECT user_id FROM vault_access WHERE vault_id = ?
       UNION
       SELECT gk.user_id FROM vault_group_access vga
         JOIN group_members gm ON gm.group_id = vga.group_id
         JOIN group_keys gk ON gk.group_id = gm.group_id AND gk.user_id = gm.user_id
        WHERE vga.vault_id = ?) AS people`,
    vaultId,
    vaultId,
  )!.n;
}

/** People (direct grants) who can manage the vault, apart from `exceptUserId`. */
export function otherManagers(vaultId: string, exceptUserId: string): number {
  return one<{ n: number }>(
    `SELECT COUNT(*) n FROM vault_access a JOIN users u ON u.id = a.user_id
      WHERE a.vault_id = ? AND a.user_id != ? AND u.state != 'suspended' AND (${PERMS_SQL("a")} & 2048) != 0`,
    vaultId,
    exceptUserId,
  )!.n;
}

export function toVaultRecord(v: VaultRow, a: EffectiveAccess): VaultRecord {
  return {
    id: v.id,
    type: v.type as VaultRecord["type"],
    encAttrs: JSON.parse(v.enc_attrs),
    encVaultKey: a.encVaultKey,
    permission: a.permission,
    permissions: a.permissions,
    memberCount: memberCount(v.id),
    createdAt: v.created_at,
    updatedAt: v.updated_at,
    travelSafe: !!v.travel_safe,
    recoveryWrapped: !!v.recovery_enc_key,
    ...(a.via ? { via: a.via } : {}),
  };
}

/** Every vault the user can open right now (respecting Travel Mode). */
export function myVaults(userId: string): VaultRecord[] {
  const user = one<{ travel_mode: number }>("SELECT travel_mode FROM users WHERE id = ?", userId);
  const rows = all<VaultRow>(
    `SELECT v.* FROM vaults v WHERE v.id IN (
        SELECT vault_id FROM vault_access WHERE user_id = ?
        UNION
        SELECT vga.vault_id FROM vault_group_access vga
          JOIN group_members gm ON gm.group_id = vga.group_id AND gm.user_id = ?
          JOIN group_keys gk ON gk.group_id = vga.group_id AND gk.user_id = ?)
      ${user?.travel_mode ? "AND v.travel_safe = 1" : ""}
      ORDER BY v.created_at`,
    userId,
    userId,
    userId,
  );
  return rows.flatMap((v) => {
    const a = effectiveAccess(userId, v.id);
    return a ? [toVaultRecord(v, a)] : [];
  });
}

// ───────────────────────────── guests ─────────────────────────────

/**
 * Guests (role "guest") use exactly one shared vault: no Personal vault, no groups, can't manage vaults. 409 when
 * a grant of `vaultId` to the person would break that.
 */
export function assertGuestGrant(userId: string, vaultId: string, mask: number) {
  const u = one<{ role: string }>("SELECT role FROM users WHERE id = ?", userId);
  if (u?.role !== "guest") return;
  if (mask & 2048) throw new HttpError(400, "guest_manage", msg("Guests can't manage vaults."));
  const other = one("SELECT 1 FROM vault_access WHERE user_id = ? AND vault_id != ? LIMIT 1", userId, vaultId);
  if (other) throw new HttpError(409, "guest_single_vault", msg("Guests can use only one vault. Remove them from their other vault first, or invite them as a member."));
}

/** Guests can't be in groups (a group could give them more than one vault). */
export function assertNoGuests(accountId: string, userIds: string[]) {
  for (const id of userIds) {
    if (one("SELECT 1 FROM users WHERE id = ? AND account_id = ? AND role = 'guest'", id, accountId)) {
      throw new HttpError(400, "guest_group", msg("Guests can't be added to groups. Give them access to their vault directly."));
    }
  }
}

export interface ItemRow {
  id: string;
  vault_id: string;
  enc: string;
  state: string;
  trashed_at: number | null;
  version: number;
  updated_at: number;
  deleted: number;
}

export const toItemRecord = (r: ItemRow): ItemRecord => ({
  id: r.id,
  vaultId: r.vault_id,
  enc: r.deleted ? { iv: "", ct: "" } : JSON.parse(r.enc),
  state: r.state as ItemRecord["state"],
  version: r.version,
  updatedAt: r.updated_at,
  deleted: Boolean(r.deleted),
});
