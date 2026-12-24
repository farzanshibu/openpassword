/**
 * Offline changes: what a device keeps while it can't reach the server, and how it sends them once it can.
 *
 * An entry is one item's pending change: the whole item encrypted with its vault key, exactly as
 * PUT /api/items/{id} takes it, plus what the server is told in the clear anyway (item and vault ids, state, the
 * attachments it uses, the version it was based on). Nothing is stored in plaintext. Several changes to one item
 * made offline fold into one entry (the latest snapshot), which keeps its place in the queue. The entry also keeps
 * the item as the server had it before the first change (`base`, the server's own ciphertext), so a conflict can be
 * merged instead of one side being thrown away.
 *
 * Replaying (in queue order, one entry at a time, each save conditional on `baseVersion`):
 *  - saved → done;
 *  - 409 with the server's current record:
 *     - it already holds this exact change (an earlier replay whose answer was lost) → done;
 *     - the other device and this one changed different things (fields, websites, places, tags, favorite, state) → both
 *       changes are kept in one version, saved on top of the server's;
 *     - both changed the same thing → the server's version stays and this one is saved as a new item,
 *       "… (conflicted copy)" — nobody's data is overwritten;
 *  - 410 (deleted permanently elsewhere) → this change is saved as a new item, unless it was a move to Recently
 *    Deleted anyway;
 *  - refused (permissions changed meanwhile, vault gone, invalid) → dropped, and the app says so;
 *  - anything else (network down, server busy, session ended) → stop; this entry and the rest stay queued.
 * Copies get an id derived from the entry, so a replay that's interrupted and run again never makes two.
 */
import { ApiError } from "./api.ts";
import type { EncBlob } from "./crypto.ts";
import { sha256 } from "./crypto.ts";
import { toHex } from "./encoding.ts";
import { itemFileIds } from "./events.ts";
import { HISTORY_LIMIT } from "./items.ts";
import { itemState, type Item, type ItemData, type ItemLocation, type ItemRecord, type ItemState, type ItemVersion, type Section, type ShareMeta, type Website } from "./types.ts";

export const OUTBOX_VERSION = 1;

/** An item as the server stored it (ciphertext, the server's format). */
export interface OutboxBase {
  vaultId: string;
  state: ItemState;
  enc: EncBlob;
}

export interface OutboxEntry {
  itemId: string;
  vaultId: string;
  /** the item to save, encrypted with its vault key (item id as associated data) */
  enc: EncBlob;
  state: ItemState;
  trashedAt: number | null;
  /** attachments the item uses (sent with every save) */
  fileIds: string[];
  /** the server's version this change is based on (0: an item created offline) */
  baseVersion: number;
  /** the item as the server had it at `baseVersion` (null for a new item), for merging on conflict */
  base: OutboxBase | null;
  /** when the first change to this item was queued: replay order */
  queuedAt: number;
  /** bumped by every change folded into the entry, so a replay only settles the snapshot it sent */
  seq: number;
}

/** What a device keeps per account (IndexedDB on the web). */
export interface Outbox {
  version: typeof OUTBOX_VERSION;
  userId: string;
  entries: OutboxEntry[];
}

export type OutboxChange = Omit<OutboxEntry, "queuedAt" | "seq">;

/**
 * Adds a change to the queue. A change to an item that's already queued replaces that entry's snapshot and keeps
 * its place, `baseVersion` and `base` (the server still has the version the first change was based on).
 */
export function queueChange(entries: readonly OutboxEntry[], change: OutboxChange, now = Date.now()): OutboxEntry[] {
  const i = entries.findIndex((e) => e.itemId === change.itemId);
  if (i < 0) return [...entries, { ...change, queuedAt: now, seq: 1 }];
  const prev = entries[i];
  const next: OutboxEntry = { ...prev, vaultId: change.vaultId, enc: change.enc, state: change.state, trashedAt: change.trashedAt, fileIds: change.fileIds, seq: prev.seq + 1 };
  return entries.map((e, n) => (n === i ? next : e));
}

/**
 * The server now holds `saved` for the item `sent` was about: the entry goes — or, when a newer change to the item
 * was queued meanwhile (another tab, or while the request was out), that change is now based on `saved`.
 */
export function settleEntry(entries: readonly OutboxEntry[], sent: Pick<OutboxEntry, "itemId" | "seq">, saved: Pick<ItemRecord, "vaultId" | "state" | "enc" | "version">): OutboxEntry[] {
  const cur = entries.find((e) => e.itemId === sent.itemId);
  if (!cur) return [...entries];
  if (cur.seq === sent.seq) return entries.filter((e) => e !== cur);
  return entries.map((e) => (e === cur ? { ...cur, baseVersion: saved.version, base: { vaultId: saved.vaultId, state: saved.state, enc: saved.enc } } : e));
}

/** Removes the entry `sent` came from, unless a newer change to the item was queued meanwhile. */
export function dropEntry(entries: readonly OutboxEntry[], sent: Pick<OutboxEntry, "itemId" | "seq">): OutboxEntry[] {
  return entries.filter((e) => !(e.itemId === sent.itemId && e.seq === sent.seq));
}

// ───────────────────────────── comparing and merging items ─────────────────────────────

function canonical(v: unknown): unknown {
  if (Array.isArray(v)) return v.map(canonical);
  if (v && typeof v === "object") {
    const out: Record<string, unknown> = {};
    for (const k of Object.keys(v).sort()) {
      const x = (v as Record<string, unknown>)[k];
      if (x === null || x === undefined || (Array.isArray(x) && x.length === 0)) continue;
      out[k] = canonical(x);
    }
    return out;
  }
  return v;
}

/** JSON with sorted keys, leaving out null, undefined and empty lists (which older and newer apps write differently). */
export const canonicalJson = (v: unknown): string => JSON.stringify(canonical(v ?? null)) ?? "null";
const same = (a: unknown, b: unknown) => canonicalJson(a) === canonicalJson(b);

const DATA_ONLY = (i: Partial<Item>): Partial<ItemData> => {
  const { id: _id, vaultId: _v, version: _ver, ...data } = i;
  void _id;
  void _v;
  void _ver;
  return { ...data, favorite: !!data.favorite };
};

/** Whether two copies of an item hold the same contents (ids and versions aside). */
export const sameItemData = (a: Partial<Item>, b: Partial<Item>): boolean => same(DATA_ONLY(a), DATA_ONLY(b));

const CONFLICT = Symbol("conflict");
type Merged<T> = T | typeof CONFLICT;

/** Three-way pick: whichever side changed it, or either when both made the same change. */
function pick3<T>(base: T | undefined, local: T, remote: T): Merged<T> {
  if (same(local, remote) || same(local, base)) return remote;
  if (same(remote, base)) return local;
  return CONFLICT;
}

/** Order of the ids common to all three lists. */
const commonOrder = (ids: string[], keep: Set<string>) => ids.filter((id) => keep.has(id));

/**
 * Three-way merge of a list of things with ids (sections, fields, websites, share links, history): additions from
 * both sides, deletions from both sides, and `one` for things both still have. A thing changed on one side and
 * deleted on the other is a conflict. Order: the side that reordered, otherwise the other device's, then additions.
 */
function mergeList<T>(base: T[] | undefined, local: T[] | undefined, remote: T[] | undefined, idOf: (x: T) => string, one: (b: T | undefined, l: T, r: T) => Merged<T>): Merged<T[]> {
  const b = base ?? [];
  const l = local ?? [];
  const r = remote ?? [];
  const B = new Map(b.map((x) => [idOf(x), x]));
  const L = new Map(l.map((x) => [idOf(x), x]));
  const R = new Map(r.map((x) => [idOf(x), x]));
  // duplicate ids (damaged data): only whole-list changes can be merged
  if (B.size !== b.length || L.size !== l.length || R.size !== r.length) return pick3(base, l, r);
  const out = new Map<string, T>();
  for (const id of new Set([...B.keys(), ...L.keys(), ...R.keys()])) {
    const bx = B.get(id);
    const lx = L.get(id);
    const rx = R.get(id);
    if (lx !== undefined && rx !== undefined) {
      const m = one(bx, lx, rx);
      if (m === CONFLICT) return CONFLICT;
      out.set(id, m);
    } else if (lx !== undefined) {
      if (bx === undefined) out.set(id, lx); // added here
      else if (!same(lx, bx)) return CONFLICT; // changed here, deleted there
    } else if (rx !== undefined) {
      if (bx === undefined) out.set(id, rx); // added there
      else if (!same(rx, bx)) return CONFLICT; // deleted here, changed there
    }
  }
  const everywhere = new Set([...B.keys()].filter((id) => L.has(id) && R.has(id)));
  const ids = (xs: T[]) => xs.map(idOf).filter((id) => out.has(id));
  const localReordered = same(commonOrder(r.map(idOf), everywhere), commonOrder(b.map(idOf), everywhere)) && !same(commonOrder(l.map(idOf), everywhere), commonOrder(b.map(idOf), everywhere));
  const [first, second] = localReordered ? [ids(l), ids(r)] : [ids(r), ids(l)];
  const order = [...first, ...second.filter((id) => !first.includes(id))];
  return order.map((id) => out.get(id)!);
}

/** Three-way merge of a set of strings (tags, dismissed Watchtower alerts). Never conflicts. */
function mergeSet(base: string[] | undefined, local: string[] | undefined, remote: string[] | undefined): string[] {
  const b = new Set(base ?? []);
  const l = new Set(local ?? []);
  const out = (remote ?? []).filter((x) => !(b.has(x) && !l.has(x))); // removed here
  for (const x of local ?? []) if (!b.has(x) && !out.includes(x)) out.push(x); // added here
  return out;
}

function mergeSection(b: Section | undefined, l: Section, r: Section): Merged<Section> {
  const title = pick3(b?.title, l.title, r.title);
  if (title === CONFLICT) return CONFLICT;
  const fields = mergeList(b?.fields, l.fields, r.fields, (f) => f.id, pick3);
  if (fields === CONFLICT) return CONFLICT;
  return { ...r, title, fields };
}

export interface ItemMerge {
  /** both sides' changes, when `conflicts` is empty */
  item: ItemData;
  /** what both sides changed differently (then the caller keeps both versions) */
  conflicts: string[];
  /** flags both sides changed differently, where the other device's choice was kept ("state": archived / deleted) */
  overridden: string[];
}

/**
 * Merges the changes made here (`local`) and on another device (`remote`) since `base`. Fields, sections, websites,
 * places and share links merge by id, tags and dismissed alerts as sets, history as a list; a field both sides changed
 * differently is a conflict. Whether the item is archived or in Recently Deleted is one flag: when both changed it
 * differently, the other device's choice is kept (and listed in `overridden`).
 */
export function mergeItemData(base: ItemData, local: ItemData, remote: ItemData): ItemMerge {
  const conflicts: string[] = [];
  const overridden: string[] = [];
  const out: Record<string, unknown> = {};
  const B = base as unknown as Record<string, unknown>;
  const L = local as unknown as Record<string, unknown>;
  const R = remote as unknown as Record<string, unknown>;
  const keys = new Set([...Object.keys(B), ...Object.keys(L), ...Object.keys(R)]);
  for (const k of ["archivedAt", "trashedAt", "updatedAt", "updatedBy", "id", "vaultId", "version"]) keys.delete(k);
  for (const k of keys) {
    let v: Merged<unknown>;
    switch (k) {
      case "favorite":
        v = pick3(!!base.favorite, !!local.favorite, !!remote.favorite);
        break;
      case "lastUsedAt":
        v = Math.max(local.lastUsedAt ?? 0, remote.lastUsedAt ?? 0) || undefined;
        break;
      case "tags":
      case "ignoredAlerts":
        v = mergeSet(B[k] as string[], L[k] as string[], R[k] as string[]);
        break;
      case "sections":
        v = mergeList(base.sections, local.sections, remote.sections, (s) => s.id, mergeSection);
        break;
      case "websites":
        v = mergeList<Website>(base.websites, local.websites, remote.websites, (w) => w.id, pick3);
        break;
      case "locations":
        v = mergeList<ItemLocation>(base.locations, local.locations, remote.locations, (l) => l.id, pick3);
        break;
      case "shares": {
        // share links are made and deleted online only: when the lists can't be merged, the server's stands
        const m = mergeList<ShareMeta>(base.shares, local.shares, remote.shares, (s) => s.id, pick3);
        v = m === CONFLICT ? remote.shares : m;
        break;
      }
      case "history": {
        const m = mergeList<ItemVersion>(base.history, local.history, remote.history, (h) => `${h.savedAt}:${h.savedBy ?? ""}`, pick3);
        v = (m === CONFLICT ? remote.history : m).slice().sort((a, b) => b.savedAt - a.savedAt).slice(0, HISTORY_LIMIT);
        break;
      }
      default:
        v = pick3(B[k], L[k], R[k]);
    }
    if (v === CONFLICT) conflicts.push(k);
    else if (v !== undefined) out[k] = v;
  }
  // archived / in Recently Deleted
  const [bs, ls, rs] = [itemState(base), itemState(local), itemState(remote)];
  const state = ls === bs || ls === rs ? remote : rs === bs ? local : (overridden.push("state"), remote);
  out.archivedAt = state.archivedAt ?? null;
  out.trashedAt = state.trashedAt ?? null;
  // when it was last changed, and by whom
  const newer = (local.updatedAt ?? 0) > (remote.updatedAt ?? 0) ? local : remote;
  out.updatedAt = newer.updatedAt;
  if (newer.updatedBy !== undefined) out.updatedBy = newer.updatedBy;
  return { item: out as unknown as ItemData, conflicts, overridden };
}

// ───────────────────────────── replaying ─────────────────────────────

export type OutboxPut = Pick<OutboxEntry, "vaultId" | "enc" | "state" | "trashedAt" | "baseVersion" | "fileIds">;

/** What replaying needs from the app: the API and the vault keys. */
export interface OutboxIO {
  /** PUT /api/items/{id} (rejects with ApiError) */
  put(itemId: string, body: OutboxPut): Promise<ItemRecord>;
  /** decrypts an item record (rejects when this device can't open its vault) */
  open(rec: ItemRecord): Promise<Item>;
  /** encrypts an item with its vault key */
  seal(item: Item): Promise<{ enc: EncBlob; state: ItemState; trashedAt: number | null }>;
  /** title of the copy kept when both devices changed the same thing, e.g. "GitHub (conflicted copy)" */
  copyTitle(title: string): string;
  /** whether a failure is worth trying again later (default: `isTransient`) */
  isTransient?(e: unknown): boolean;
}

export type ReplayOutcome =
  /** saved as it was (or the server already had exactly this) */
  | { kind: "saved"; entry: OutboxEntry; item: Item; record: ItemRecord }
  /** changed on another device too, in other places: both changes kept in one version */
  | { kind: "merged"; entry: OutboxEntry; item: Item; record: ItemRecord; overridden: string[] }
  /**
   * both changed the same thing: the server's version (`item`, `record`) stays and this device's is saved as `copy`.
   * (`item` and `record` are null when the server didn't send its version: the next sync brings it.)
   */
  | { kind: "copied"; entry: OutboxEntry; item: Item | null; record: ItemRecord | null; copy: Item }
  /** deleted permanently on another device: this device's version saved as a new item */
  | { kind: "recreated"; entry: OutboxEntry; local: Item; copy: Item }
  /** deleted permanently on another device, and this change was moving it to Recently Deleted anyway */
  | { kind: "dropped"; entry: OutboxEntry; local: Item }
  /** the server refused it (permissions changed meanwhile, vault gone, invalid), or this device can't open it */
  | { kind: "refused"; entry: OutboxEntry; local: Item | null; error: unknown };

/** The server refused the change: sending it again won't help (permissions, vault gone, invalid, too large). */
export const isRefusal = (e: unknown): boolean =>
  e instanceof ApiError && (e.status === 400 || e.status === 404 || e.status === 413 || e.status === 422 || (e.status === 403 && e.code === "forbidden"));

/**
 * Worth trying again later: the network or the server failed (fetch errors, timeouts, 5xx, 429), the session ended
 * (401) or the account must do something first (403 other than a permission). Not: refusals, and this device failing
 * to open or encrypt an item.
 */
export function isTransient(e: unknown): boolean {
  if (e instanceof ApiError) return !isRefusal(e);
  return e instanceof TypeError || (e instanceof Error && (e.name === "AbortError" || e.name === "TimeoutError" || e.name === "NetworkError"));
}

const recordOf = (itemId: string, x: Pick<OutboxEntry, "vaultId" | "enc" | "state">, version: number, updatedAt: number): ItemRecord => ({
  id: itemId,
  vaultId: x.vaultId,
  enc: x.enc,
  state: x.state,
  version,
  updatedAt,
  deleted: false,
});

/** A stable id for the copy an entry may need (so a replay run twice makes one copy). */
export async function copyIdFor(entry: Pick<OutboxEntry, "itemId" | "queuedAt" | "seq">): Promise<string> {
  return toHex(await sha256(`opw-offline-copy:${entry.itemId}:${entry.queuedAt}:${entry.seq}`)).slice(0, 32);
}

async function saveAsNewItem(entry: OutboxEntry, local: Item, title: string, io: OutboxIO): Promise<Item> {
  const copy: Item = {
    ...local,
    id: await copyIdFor(entry),
    version: 0,
    title,
    history: [],
    shares: [],
    archivedAt: null,
    trashedAt: null,
    // a passkey belongs to exactly one item: the original keeps it
    sections: local.sections.map((s) => ({ ...s, fields: s.fields.filter((f) => f.type !== "passkey") })),
  };
  const sealed = await io.seal(copy);
  try {
    const rec = await io.put(copy.id, { vaultId: copy.vaultId, ...sealed, baseVersion: 0, fileIds: itemFileIds(copy) });
    return { ...copy, version: rec.version };
  } catch (e) {
    // made by an earlier replay whose answer was lost
    const current = e instanceof ApiError && e.status === 409 ? (e.data as { current?: ItemRecord } | undefined)?.current : undefined;
    if (current) return { ...copy, version: current.version };
    throw e;
  }
}

async function onConflict(entry: OutboxEntry, local: Item, current: ItemRecord | undefined, io: OutboxIO, attempt = 0): Promise<ReplayOutcome> {
  if (!current) return { kind: "copied", entry, item: null, record: null, copy: await saveAsNewItem(entry, local, io.copyTitle(local.title), io) };
  const remote = await io.open(current);
  if (sameItemData(local, remote)) return { kind: "saved", entry, item: remote, record: current };
  const base = entry.base && entry.base.vaultId === remote.vaultId ? await io.open(recordOf(entry.itemId, entry.base, entry.baseVersion, entry.queuedAt)).catch(() => null) : null;
  if (base) {
    const m = mergeItemData(base, local, remote);
    if (!m.conflicts.length) {
      const merged: Item = { ...m.item, id: remote.id, vaultId: remote.vaultId, version: remote.version };
      if (sameItemData(merged, remote)) return { kind: "merged", entry, item: remote, record: current, overridden: m.overridden };
      try {
        const record = await io.put(entry.itemId, { vaultId: remote.vaultId, ...(await io.seal(merged)), baseVersion: current.version, fileIds: itemFileIds(merged) });
        return { kind: "merged", entry, item: { ...merged, version: record.version }, record, overridden: m.overridden };
      } catch (e) {
        // changed yet again meanwhile: merge with that
        const again = e instanceof ApiError && e.status === 409 ? (e.data as { current?: ItemRecord } | undefined)?.current : undefined;
        if (again && attempt < 3) return onConflict(entry, local, again, io, attempt + 1);
        throw e;
      }
    }
  }
  return { kind: "copied", entry, item: remote, record: current, copy: await saveAsNewItem(entry, local, io.copyTitle(local.title), io) };
}

async function replayOne(entry: OutboxEntry, local: Item, io: OutboxIO): Promise<ReplayOutcome> {
  try {
    const record = await io.put(entry.itemId, { vaultId: entry.vaultId, enc: entry.enc, state: entry.state, trashedAt: entry.trashedAt, baseVersion: entry.baseVersion, fileIds: entry.fileIds });
    return { kind: "saved", entry, item: { ...local, version: record.version }, record };
  } catch (e) {
    if (!(e instanceof ApiError)) throw e;
    if (e.status === 409) return onConflict(entry, local, (e.data as { current?: ItemRecord } | undefined)?.current, io);
    if (e.status === 410) {
      if (local.trashedAt) return { kind: "dropped", entry, local };
      return { kind: "recreated", entry, local, copy: await saveAsNewItem(entry, local, local.title, io) };
    }
    throw e;
  }
}

/**
 * Sends queued changes in order. `onOutcome` runs after each one (persist the queue there, so an interrupted replay
 * resumes where it stopped); an error it throws stops the replay. Returns the error that stopped it, if any: the
 * entry it was sending and the ones after it are still queued.
 */
export async function replayOutbox(entries: readonly OutboxEntry[], io: OutboxIO, onOutcome: (o: ReplayOutcome) => unknown): Promise<{ stopped: unknown }> {
  for (const entry of [...entries].sort((a, b) => a.queuedAt - b.queuedAt)) {
    let outcome: ReplayOutcome;
    let local: Item | null = null;
    try {
      local = await io.open(recordOf(entry.itemId, entry, entry.baseVersion, entry.queuedAt));
      outcome = await replayOne(entry, local, io);
    } catch (e) {
      if (local && (io.isTransient ?? isTransient)(e)) return { stopped: e };
      outcome = { kind: "refused", entry, local, error: e };
    }
    await onOutcome(outcome);
  }
  return { stopped: null };
}
