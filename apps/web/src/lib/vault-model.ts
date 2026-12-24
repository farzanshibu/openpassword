"use client";
/**
 * The vault model on top of lib/vault.ts: vault permissions (what the signed-in person can do where),
 * collections, item-usage reporting and attachment bookkeeping.
 *
 * Permissions are enforced by the server where it can (create, edit, archive, delete, import, share links,
 * manage), by cryptography for viewing, and only by this app for revealing/copying passwords, history, export,
 * copying items and printing — see @openpassword/core permissions.ts and docs/vault-permissions.md.
 */
import { create } from "zustand";
import {
  ApiError,
  decryptCollections,
  encryptCollection,
  itemFileIds,
  newId,
  permissionInfo,
  vaultCan,
  vaultPermissions,
  type Collection,
  type CollectionData,
  type CollectionRecord,
  type Item,
  type ItemUsageAction,
  type ItemUsageField,
  type ItemUsageReport,
  type VaultPermissionName,
} from "@openpassword/core";
import { noteUse } from "./account-prefs";
import { api } from "./client";
import { FriendlyError, useVault } from "./vault";
import { t } from "@openpassword/core";

// ───────────────────────────── permissions ─────────────────────────────

/**
 * Permissions that change data. Offline, item changes (create, edit, archive, Recently Deleted, duplicate) are kept on
 * the device and synced later when this session can (`offlineEdits`); the rest needs the server itself. Deleting
 * permanently, moving to another vault, attachments and share links also need it: see needsServer in lib/vault.ts.
 */
const WRITES = new Set<VaultPermissionName>(["create_items", "edit_items", "archive_items", "delete_items", "import_items", "copy_and_share_items", "manage_vault"]);
const QUEUEABLE = new Set<VaultPermissionName>(["create_items", "edit_items", "archive_items", "delete_items", "copy_and_share_items"]);

/** Offline, can this be done now (kept on the device for later), as far as being offline goes? */
const allowedOffline = (s: { offline: boolean; offlineEdits: boolean }, name: VaultPermissionName) => !s.offline || !WRITES.has(name) || (QUEUEABLE.has(name) && s.offlineEdits);

/** My permissions in a vault (bitmask; 0 when I can't open it). */
export function vaultPerms(vaultId: string | undefined | null): number {
  const v = vaultId ? useVault.getState().vaults.find((x) => x.id === vaultId) : undefined;
  return v ? vaultPermissions(v) : 0;
}

/** Can I do this in that vault right now? Changes also need the server to be reachable. */
export function can(vaultId: string | undefined | null, name: VaultPermissionName): boolean {
  const s = useVault.getState();
  if (!allowedOffline(s, name)) return false;
  return vaultCan(vaultId ? s.vaults.find((x) => x.id === vaultId) : undefined, name);
}

/** `can` for every vault the items are in. */
export const canAll = (items: Pick<Item, "vaultId">[], name: VaultPermissionName) => items.length > 0 && items.every((i) => can(i.vaultId, name));

/** Reactive `can` for components. */
export function useCan(vaultId: string | undefined | null, name: VaultPermissionName): boolean {
  return useVault((s) => {
    // a share link's snapshot (share-view.tsx) is in no vault: whoever has the link may read what's in it
    if (vaultId === "") return name === "view_and_copy_passwords";
    if (!allowedOffline(s, name)) return false;
    return vaultCan(vaultId ? s.vaults.find((x) => x.id === vaultId) : undefined, name);
  });
}

/** Can I create share links for items in this vault (permissions, account policy, not a guest, the server reachable)? */
export function canShareLinks(vaultId: string): boolean {
  const s = useVault.getState();
  return !s.offline && s.policies.allowItemSharing && s.me?.role !== "guest" && can(vaultId, "copy_and_share_items") && can(vaultId, "view_and_copy_passwords");
}

/** "You can't <do this> in <vault> (needs “Delete items”)." for a permission I lack. */
export function deniedMessage(vaultId: string, name: VaultPermissionName): string {
  const s = useVault.getState();
  const v = s.vaults.find((x) => x.id === vaultId);
  if (!allowedOffline(s, name)) {
    if (s.offlineEdits && name === "import_items") return t("Importing needs a connection to the server.");
    if (s.offlineEdits && name === "manage_vault") return t("Managing vaults needs a connection to the server.");
    return t("You're offline. Changes can be saved once OpenPassword reconnects.");
  }
  return t("You don't have permission to do that in {vault} (needs “{label}”).", { vault: v ? `“${v.name}”` : t("this vault"), label: t(permissionInfo(name).label) });
}

export function requireCan(vaultId: string, name: VaultPermissionName) {
  if (!can(vaultId, name)) throw new FriendlyError(deniedMessage(vaultId, name));
}

// ───────────────────────────── collections ─────────────────────────────

interface CollectionsState {
  list: Collection[];
  /** the collection the sidebar shows (null: all vaults); remembered per account on this device */
  selected: string | null;
}

export const useCollections = create<CollectionsState>(() => ({ list: [], selected: null }));

const selKey = () => `opw.collection.${useVault.getState().me?.id ?? ""}`;

function loadSelected(): string | null {
  try {
    return localStorage.getItem(selKey()) || null;
  } catch {
    return null;
  }
}

export function selectCollection(id: string | null) {
  try {
    if (id) localStorage.setItem(selKey(), id);
    else localStorage.removeItem(selKey());
  } catch {
    /* storage unavailable */
  }
  useCollections.setState({ selected: id });
}

let lastCollections = "";

/** Decrypts the collections from a sync (with my account key). */
export async function applyCollections(recs: CollectionRecord[] | undefined) {
  if (!recs) return;
  const sig = JSON.stringify(recs.map((r) => [r.id, r.version]));
  const keys = useVault.getState().keys;
  if (!keys || sig === lastCollections) return;
  const list = await decryptCollections(keys.symKey, recs);
  if (useVault.getState().keys !== keys) return; // locked meanwhile
  lastCollections = sig;
  const selected = useCollections.getState().selected ?? loadSelected();
  useCollections.setState({ list, selected: selected && list.some((c) => c.id === selected) ? selected : null });
}

export function clearVaultModel() {
  lastCollections = "";
  useCollections.setState({ list: [], selected: null });
  pending.length = 0;
  seenOpen.clear();
}

/** Creates (no id) or updates a collection, encrypted with my account key. */
export async function saveCollection(c: CollectionData & { id?: string; version?: number }): Promise<Collection> {
  const keys = useVault.getState().keys;
  if (!keys) throw new FriendlyError(t("Unlock OpenPassword to continue."));
  const id = c.id ?? newId();
  const order = c.id ? c.order : Math.max(0, ...useCollections.getState().list.map((x) => x.order + 1));
  try {
    const rec = await api.putCollection(id, { enc: await encryptCollection(keys.symKey, { ...c, id, order }), baseVersion: c.version ?? 0 });
    const saved: Collection = { ...c, order, id, version: rec.version };
    useCollections.setState((s) => ({ list: [...s.list.filter((x) => x.id !== id), saved].sort((a, b) => a.order - b.order || a.name.localeCompare(b.name)) }));
    lastCollections = "";
    return saved;
  } catch (e) {
    if (e instanceof ApiError && e.status === 409) throw new FriendlyError(t("This collection was changed on another device. Close and try again."));
    if (e instanceof ApiError) throw new FriendlyError(e.message);
    throw e;
  }
}

export async function deleteCollection(id: string) {
  try {
    await api.deleteCollection(id);
  } catch (e) {
    if (e instanceof ApiError) throw new FriendlyError(e.message);
    throw e;
  }
  lastCollections = "";
  useCollections.setState((s) => ({ list: s.list.filter((c) => c.id !== id), selected: s.selected === id ? null : s.selected }));
  if (useCollections.getState().selected === null) selectCollection(null);
}

// ───────────────────────────── item usage ─────────────────────────────

const pending: ItemUsageReport[] = [];
let flushTimer: ReturnType<typeof setTimeout> | null = null;
/** "open" is reported at most once per item every 10 minutes */
const seenOpen = new Map<string, number>();

/**
 * Records that I used an item — ids, the action and the kind of field, never values — when the account reports
 * item usage. Sent in batches.
 */
export function reportUsage(item: Pick<Item, "id" | "vaultId">, action: ItemUsageAction, field?: ItemUsageField) {
  if (action !== "open") noteUse(item); // on this device only; looking at an item counts once it has stayed open (item-detail.tsx)
  const s = useVault.getState();
  if (!s.policies.itemUsageReporting || s.phase !== "unlocked") return;
  if (action === "open") {
    const last = seenOpen.get(item.id) ?? 0;
    if (Date.now() - last < 10 * 60_000) return;
    seenOpen.set(item.id, Date.now());
  }
  pending.push({ itemId: item.id, vaultId: item.vaultId, action, ...(field ? { field } : {}), at: Date.now() });
  if (pending.length >= 50) void flushUsage();
  else if (!flushTimer) flushTimer = setTimeout(() => void flushUsage(), 5_000);
}

export async function flushUsage() {
  if (flushTimer) clearTimeout(flushTimer);
  flushTimer = null;
  if (!pending.length || useVault.getState().offline) return;
  const batch = pending.splice(0, 200);
  try {
    await api.reportItemUsage(batch);
  } catch (e) {
    // keep them for the next try when the server couldn't be reached; drop them when it refused
    if (!(e instanceof ApiError)) pending.unshift(...batch.slice(0, 200 - pending.length));
  }
}

if (typeof window !== "undefined") {
  window.addEventListener("pagehide", () => void flushUsage());
  document.addEventListener("visibilitychange", () => document.visibilityState === "hidden" && void flushUsage());
}

/** Kind of a field, for usage reports. */
export function usageField(f: { type: string; purpose?: string; label?: string }): ItemUsageField {
  if (f.purpose === "USERNAME") return "username";
  if (f.purpose === "PASSWORD" || /password/i.test(f.label ?? "")) return "password";
  if (f.type === "otp") return "otp";
  if (f.type === "creditCardNumber") return "card";
  return "other";
}

// ───────────────────────────── attachments ─────────────────────────────

/** The attachments an item uses, sent with every save so the server can delete them with the item. */
export const fileIdsFor = (item: Item) => itemFileIds(item);

const RECONCILED_KEY = "opw.filesReconciled";
const DAY = 864e5;

function reconciledAt(): Record<string, number> {
  try {
    return JSON.parse(localStorage.getItem(RECONCILED_KEY) || "{}");
  } catch {
    return {};
  }
}

/**
 * Tells the server which attachments the items of each vault I can delete from use, so it removes attachments
 * nothing uses any more (e.g. of items deleted by older apps). At most once a day per vault unless `force`.
 * Returns how many attachments and bytes were freed.
 */
export async function reconcileAttachments(force = false): Promise<{ deleted: number; freed: number }> {
  const s = useVault.getState();
  if (s.offline || s.phase !== "unlocked" || !s.syncAt) return { deleted: 0, freed: 0 };
  const done = reconciledAt();
  let deleted = 0;
  let freed = 0;
  for (const v of s.vaults) {
    if (!vaultCan(v, "delete_items")) continue;
    if (!force && Date.now() - (done[v.id] ?? 0) < DAY) continue;
    const refs: Record<string, string[]> = {};
    for (const it of Object.values(useVault.getState().items)) if (it.vaultId === v.id) refs[it.id] = itemFileIds(it);
    try {
      const r = await api.reconcileFiles({ vaultId: v.id, syncedAt: useVault.getState().syncAt, refs });
      deleted += r.deleted;
      freed += r.freed;
      done[v.id] = Date.now();
    } catch {
      /* stale or incomplete view (try again after the next sync), or no longer allowed */
    }
  }
  try {
    localStorage.setItem(RECONCILED_KEY, JSON.stringify(done));
  } catch {
    /* storage unavailable */
  }
  return { deleted, freed };
}

let reconcileTimer: ReturnType<typeof setTimeout> | null = null;

/** Called after each sync: collections, and a daily attachment clean-up a little after a full sync. */
export async function afterSync(collections: CollectionRecord[] | undefined, full: boolean) {
  try {
    await applyCollections(collections);
  } catch {
    /* keep the previous list */
  }
  if (full && !reconcileTimer) {
    reconcileTimer = setTimeout(() => {
      reconcileTimer = null;
      void reconcileAttachments();
    }, 15_000);
  }
}

export function formatBytes(n: number): string {
  const MB = 1024 * 1024;
  if (n < 1024) return t("{n} B", { n });
  if (n < MB) return t("{Math} KB", { Math: Math.round(n / 1024) });
  if (n < 1024 * MB) return t("{toFixed} MB", { toFixed: (n / MB).toFixed(n < 10 * MB ? 1 : 0) });
  return t("{toFixed} GB", { toFixed: (n / 1024 / MB).toFixed(1) });
}
