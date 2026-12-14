/**
 * Vault permissions: twelve of them, held as a bitmask per grant (a person's or a group's), the
 * effective permissions of a person being the union of their direct grant and their groups' grants.
 *
 * Every permission says how it's enforced, and the apps show that label next to it so nobody is misled:
 *  - "crypto": only people with the permission get the vault key, so nobody else can decrypt the items — not even
 *    the server. (View items, the base of every other permission.)
 *  - "server": the server refuses the request without the permission, whatever app is used.
 *  - "client": OpenPassword's apps honour it, but someone who can view the items holds the vault key and could read,
 *    copy, export or print them with a modified app. These are conveniences and guard rails, not security walls.
 *
 * See docs/vault-permissions.md for what each app checks.
 */
import { msg, t } from "./i18n/index.ts";
import type { VaultPermission } from "./types.ts";

export type VaultPermissionName =
  | "view_items"
  | "create_items"
  | "edit_items"
  | "archive_items"
  | "delete_items"
  | "view_and_copy_passwords"
  | "view_item_history"
  | "import_items"
  | "export_items"
  | "copy_and_share_items"
  | "print_items"
  | "manage_vault";

export type Enforcement = "crypto" | "server" | "client";

export interface VaultPermissionInfo {
  name: VaultPermissionName;
  bit: number;
  label: string;
  /** what the permission lets someone do */
  description: string;
  /** the strongest layer that enforces it */
  enforcement: Enforcement;
  /** exactly how it's enforced (shown next to the permission) */
  enforcementNote: string;
  /** permissions this one needs (granting it grants these too) */
  requires: VaultPermissionName[];
}

export const PERM = {
  VIEW_ITEMS: 1,
  CREATE_ITEMS: 2,
  EDIT_ITEMS: 4,
  ARCHIVE_ITEMS: 8,
  DELETE_ITEMS: 16,
  VIEW_AND_COPY_PASSWORDS: 32,
  VIEW_ITEM_HISTORY: 64,
  IMPORT_ITEMS: 128,
  EXPORT_ITEMS: 256,
  COPY_AND_SHARE_ITEMS: 512,
  PRINT_ITEMS: 1024,
  MANAGE_VAULT: 2048,
} as const;

/** Every permission, in the order apps list them. */
export const VAULT_PERMISSIONS: readonly VaultPermissionInfo[] = [
  {
    name: "view_items",
    bit: PERM.VIEW_ITEMS,
    label: msg("View items"),
    description: msg("See the vault and its items, and fill them with the browser extension."),
    enforcement: "crypto",
    enforcementNote: msg("Only people and groups with access receive the vault key, so nobody else can decrypt the items — not even the server."),
    requires: [],
  },
  {
    name: "create_items",
    bit: PERM.CREATE_ITEMS,
    label: msg("Create items"),
    description: msg("Add new items and attachments to the vault, and move or copy items into it."),
    enforcement: "server",
    enforcementNote: msg("The server refuses new items in this vault."),
    requires: ["view_items"],
  },
  {
    name: "edit_items",
    bit: PERM.EDIT_ITEMS,
    label: msg("Edit items"),
    description: msg("Change existing items, their attachments, favorites and tags."),
    enforcement: "server",
    enforcementNote: msg("The server refuses changes to existing items. Editing shows every field, so it includes View and copy passwords."),
    requires: ["view_items", "view_and_copy_passwords"],
  },
  {
    name: "archive_items",
    bit: PERM.ARCHIVE_ITEMS,
    label: msg("Archive items"),
    description: msg("Move items to the Archive and back."),
    enforcement: "server",
    enforcementNote: msg("The server refuses moving items to or from the Archive. It includes Edit items: an item's encrypted contents change when it's archived, and the server can't tell those changes apart."),
    requires: ["view_items", "edit_items"],
  },
  {
    name: "delete_items",
    bit: PERM.DELETE_ITEMS,
    label: msg("Delete items"),
    description: msg("Move items to Recently Deleted, restore them, delete them permanently or move them to another vault."),
    enforcement: "server",
    enforcementNote: msg("The server refuses deleting, restoring and moving items out of the vault. It includes Edit items, for the same reason as Archive items."),
    requires: ["view_items", "edit_items"],
  },
  {
    name: "view_and_copy_passwords",
    bit: PERM.VIEW_AND_COPY_PASSWORDS,
    label: msg("View and copy passwords"),
    description: msg("Reveal and copy passwords and other concealed fields. Without it, apps can still fill them."),
    enforcement: "client",
    enforcementNote: msg("Apps hide concealed fields and won't copy them. Anyone who can view items holds the vault key, so a modified app could still read them."),
    requires: ["view_items"],
  },
  {
    name: "view_item_history",
    bit: PERM.VIEW_ITEM_HISTORY,
    label: msg("View item history"),
    description: msg("See and restore earlier versions of items and their password history."),
    enforcement: "client",
    enforcementNote: msg("History is stored inside each encrypted item, so apps hide it but can't make it unreadable."),
    requires: ["view_items", "view_and_copy_passwords"],
  },
  {
    name: "import_items",
    bit: PERM.IMPORT_ITEMS,
    label: msg("Import items"),
    description: msg("Import items from files into the vault."),
    enforcement: "server",
    enforcementNote: msg("The server refuses saves that apps mark as imports. Someone who can create items can still add them one at a time."),
    requires: ["view_items", "create_items"],
  },
  {
    name: "export_items",
    bit: PERM.EXPORT_ITEMS,
    label: msg("Export items"),
    description: msg("Include the vault's items in exports. The account's export policy also applies."),
    enforcement: "client",
    enforcementNote: msg("Apps leave the vault out of exports. A modified app could still export what it can view."),
    requires: ["view_items", "view_and_copy_passwords", "view_item_history"],
  },
  {
    name: "copy_and_share_items",
    bit: PERM.COPY_AND_SHARE_ITEMS,
    label: msg("Copy and share items"),
    description: msg("Create share links, duplicate items and copy them to other vaults."),
    enforcement: "client",
    enforcementNote: msg("The server refuses new share links; apps won't duplicate items or copy them to other vaults (a modified app could)."),
    requires: ["view_items", "view_and_copy_passwords", "view_item_history"],
  },
  {
    name: "print_items",
    bit: PERM.PRINT_ITEMS,
    label: msg("Print items"),
    description: msg("Print items."),
    enforcement: "client",
    enforcementNote: msg("Apps don't offer printing. Anything shown on screen can still be captured."),
    requires: ["view_items", "view_and_copy_passwords", "view_item_history"],
  },
  {
    name: "manage_vault",
    bit: PERM.MANAGE_VAULT,
    label: msg("Manage vault"),
    description: msg("Change the vault's name, icon and Travel Mode setting, choose who has access and with which permissions, and delete the vault."),
    enforcement: "server",
    enforcementNote: msg("The server refuses changes to the vault and its access list from anyone else."),
    requires: ["view_items"],
  },
];

const BY_NAME = new Map(VAULT_PERMISSIONS.map((p) => [p.name, p]));

/** Every permission bit. */
export const ALL_PERMISSIONS = VAULT_PERMISSIONS.reduce((m, p) => m | p.bit, 0);

export const permissionInfo = (name: VaultPermissionName): VaultPermissionInfo => BY_NAME.get(name)!;
export const permissionBit = (name: VaultPermissionName): number => BY_NAME.get(name)!.bit;
export const isPermissionName = (s: unknown): s is VaultPermissionName => typeof s === "string" && BY_NAME.has(s as VaultPermissionName);

/** Adds what each granted permission requires (and drops unknown bits). 0 stays 0: no access. */
export function normalizePermissions(mask: number): number {
  let m = Number.isInteger(mask) && mask > 0 ? mask & ALL_PERMISSIONS : 0;
  for (let changed = true; changed; ) {
    changed = false;
    for (const p of VAULT_PERMISSIONS) {
      if (!(m & p.bit)) continue;
      for (const r of p.requires) {
        const b = permissionBit(r);
        if (!(m & b)) {
          m |= b;
          changed = true;
        }
      }
    }
  }
  return m;
}

/** Turns one permission on (with what it requires) or off (with everything that requires it). */
export function togglePermission(mask: number, name: VaultPermissionName, on: boolean): number {
  if (on) return normalizePermissions(mask | permissionBit(name));
  let m = mask & ~permissionBit(name);
  for (let changed = true; changed; ) {
    changed = false;
    for (const p of VAULT_PERMISSIONS) {
      if (m & p.bit && p.requires.some((r) => !(m & permissionBit(r)))) {
        m &= ~p.bit;
        changed = true;
      }
    }
  }
  return m;
}

export const hasPermission = (mask: number, name: VaultPermissionName): boolean => (mask & permissionBit(name)) !== 0;

export const permissionNames = (mask: number): VaultPermissionName[] => VAULT_PERMISSIONS.filter((p) => mask & p.bit).map((p) => p.name);

export function permissionsFromNames(names: readonly string[]): number {
  return normalizePermissions(names.reduce((m, n) => (isPermissionName(n) ? m | permissionBit(n) : m), 0));
}

// ───────────────────────────── presets ─────────────────────────────

export type PermissionPresetId = "view_hidden" | "view" | "edit" | "manage";

export interface PermissionPreset {
  id: PermissionPresetId;
  label: string;
  description: string;
  mask: number;
}

const bits = (...names: VaultPermissionName[]) => normalizePermissions(names.reduce((m, n) => m | permissionBit(n), 0));

export const PERMISSION_PRESETS: readonly PermissionPreset[] = [
  {
    id: "view_hidden",
    label: msg("Fill only"),
    description: msg("See items and fill them in apps; passwords stay hidden"),
    mask: bits("view_items"),
  },
  {
    id: "view",
    label: msg("View"),
    description: msg("See and copy items, including passwords and history"),
    mask: bits("view_items", "view_and_copy_passwords", "view_item_history"),
  },
  {
    id: "edit",
    label: msg("View & Edit"),
    description: msg("Create, edit, archive, delete, import, export, share and print items"),
    mask: bits(
      "view_items",
      "view_and_copy_passwords",
      "view_item_history",
      "create_items",
      "edit_items",
      "archive_items",
      "delete_items",
      "import_items",
      "export_items",
      "copy_and_share_items",
      "print_items",
    ),
  },
  {
    id: "manage",
    label: msg("Manage"),
    description: msg("Everything, including who has access"),
    mask: ALL_PERMISSIONS,
  },
];

export const presetMask = (id: PermissionPresetId): number => PERMISSION_PRESETS.find((p) => p.id === id)!.mask;

/** The preset these permissions match exactly, or null for a custom set. */
export const presetOf = (mask: number): PermissionPreset | null => PERMISSION_PRESETS.find((p) => p.mask === normalizePermissions(mask)) ?? null;

/** "View & Edit", or "Custom (5 of 12)". */
export function describePermissions(mask: number): string {
  const p = presetOf(mask);
  if (p) return t(p.label);
  return t("Custom ({count} of {total})", { count: permissionNames(mask).length, total: VAULT_PERMISSIONS.length });
}

// ───────────────────────────── the earlier three levels ─────────────────────────────

/** Grants made before permissions were granular: view / edit / manage. */
export function fromLegacyPermission(p: VaultPermission | string | null | undefined): number {
  return p === "manage" ? presetMask("manage") : p === "edit" ? presetMask("edit") : presetMask("view");
}

/**
 * The closest of the earlier three levels, sent alongside the bitmask so older apps keep working: "manage" with
 * Manage vault, "edit" with any permission that changes items, otherwise "view". (The server enforces the exact
 * permissions whatever an older app assumes.)
 */
export function legacyPermission(mask: number): VaultPermission {
  if (mask & PERM.MANAGE_VAULT) return "manage";
  if (mask & (PERM.CREATE_ITEMS | PERM.EDIT_ITEMS | PERM.ARCHIVE_ITEMS | PERM.DELETE_ITEMS | PERM.IMPORT_ITEMS)) return "edit";
  return "view";
}

/** Effective permissions of a vault as an app received it (older servers send only `permission`). */
export const vaultPermissions = (v: { permissions?: number | null; permission?: VaultPermission | null }): number =>
  typeof v.permissions === "number" ? v.permissions : fromLegacyPermission(v.permission);

/** Can I do this in this vault? */
export const vaultCan = (v: { permissions?: number | null; permission?: VaultPermission | null } | null | undefined, name: VaultPermissionName): boolean =>
  !!v && hasPermission(vaultPermissions(v), name);

// ───────────────────────────── what an item change needs ─────────────────────────────

export type ItemChange = "create" | "edit" | "archive" | "unarchive" | "trash" | "restore" | "delete" | "move_out" | "move_in" | "import";

/**
 * The permissions an item change needs in a vault (the server's rules, so apps can grey out what would fail):
 * state changes between active, archived and trashed need Archive items or Delete items; moving out of a vault
 * needs Delete items there and moving in needs Create items.
 */
export function permissionsForChange(change: ItemChange): VaultPermissionName[] {
  switch (change) {
    case "create":
    case "move_in":
      return ["create_items"];
    case "import":
      return ["create_items", "import_items"];
    case "edit":
      return ["edit_items"];
    case "archive":
    case "unarchive":
      return ["edit_items", "archive_items"];
    case "trash":
    case "restore":
    case "delete":
    case "move_out":
      return ["edit_items", "delete_items"];
  }
}

/** Which change an item save is, from the states before and after (the server's view: it can't read items). */
export function itemStateChange(from: "active" | "archived" | "trashed", to: "active" | "archived" | "trashed"): ItemChange {
  if (from === to) return "edit";
  if (to === "trashed" || from === "trashed") return to === "trashed" ? "trash" : "restore";
  return to === "archived" ? "archive" : "unarchive";
}

/**
 * What saving an item needs, vault by vault: `prev` is the item as stored (null for a new one), `next` what's
 * being saved. Apps check this before saving so they can explain a refusal; the server checks the same rules.
 */
export function permissionsForSave(
  prev: { vaultId: string; state: "active" | "archived" | "trashed" } | null | undefined,
  next: { vaultId: string; state: "active" | "archived" | "trashed" },
  opts: { import?: boolean } = {},
): { vaultId: string; need: VaultPermissionName[] }[] {
  if (!prev) {
    const need = permissionsForChange(opts.import ? "import" : "create");
    if (next.state !== "active") need.push(next.state === "archived" ? "archive_items" : "delete_items");
    return [{ vaultId: next.vaultId, need }];
  }
  if (prev.vaultId !== next.vaultId) {
    return [
      { vaultId: prev.vaultId, need: permissionsForChange("move_out") },
      { vaultId: next.vaultId, need: permissionsForChange("move_in") },
    ];
  }
  return [{ vaultId: next.vaultId, need: permissionsForChange(itemStateChange(prev.state, next.state)) }];
}

/** The first permission missing for these checks, or null. */
export function missingPermission(
  vaults: { id: string; name?: string; permissions?: number | null; permission?: VaultPermission | null }[],
  checks: { vaultId: string; need: VaultPermissionName[] }[],
): { vaultId: string; vaultName: string; permission: VaultPermissionName; label: string } | null {
  for (const c of checks) {
    const v = vaults.find((x) => x.id === c.vaultId);
    for (const n of c.need) if (!vaultCan(v, n)) return { vaultId: c.vaultId, vaultName: v?.name ?? t("that vault"), permission: n, label: t(permissionInfo(n).label) };
  }
  return null;
}

/** Fields whose values "View and copy passwords" governs (apps hide them without it). */
export const isConcealedField = (f: { type: string; purpose?: string }): boolean =>
  f.type === "concealed" || f.type === "otp" || f.type === "sshKey" || f.type === "creditCardNumber" || f.purpose === "PASSWORD";
