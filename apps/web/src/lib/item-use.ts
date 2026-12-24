/**
 * Which items were used on this device, for "Recently opened" and the "Recently used" / "Frequently used" orders.
 * Item ids, a count and a time only: never titles or anything else from an item. Pure; stored by account-prefs.ts.
 */
export interface ItemUse {
  /** times opened, copied from, filled… */
  n: number;
  /** when last (ms) */
  at: number;
}
export type ItemUses = Record<string, ItemUse>;

export const RECENT_LIMIT = 12;
/** ids kept for sorting; the least recently used go first */
const KEEP = 1000;

export function addUse(uses: ItemUses, id: string, now = Date.now()): ItemUses {
  const next = { ...uses, [id]: { n: (uses[id]?.n ?? 0) + 1, at: now } };
  const ids = Object.keys(next);
  if (ids.length <= KEEP) return next;
  return Object.fromEntries(ids.sort((a, b) => next[b].at - next[a].at).slice(0, KEEP).map((i) => [i, next[i]]));
}

/** Without items that are gone (deleted, or their vault isn't available any more); the same object when none are. */
export function keepUses(uses: ItemUses, exists: (id: string) => boolean): ItemUses {
  const ids = Object.keys(uses);
  const kept = ids.filter(exists);
  return kept.length === ids.length ? uses : Object.fromEntries(kept.map((i) => [i, uses[i]]));
}

export const recentIds = (uses: ItemUses): string[] => Object.keys(uses).sort((a, b) => uses[b].at - uses[a].at);

/** Reads what was stored; anything that doesn't look right is dropped. */
export function readUses(raw: unknown): ItemUses {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return {};
  return Object.fromEntries(
    Object.entries(raw as Record<string, Partial<ItemUse> | null>).flatMap(([id, u]) => (u && Number.isFinite(u.n) && Number.isFinite(u.at) ? [[id, { n: Number(u.n), at: Number(u.at) }]] : [])),
  );
}

/** Used items in order (most recent or most often first; `asc` turns that around), then the others by title. */
export function sortByUse<T extends { id: string; title: string }>(items: readonly T[], uses: ItemUses, by: "recent" | "frequent", dir: "asc" | "desc"): { used: T[]; unused: T[] } {
  const sign = dir === "desc" ? 1 : -1;
  const used = items.filter((i) => uses[i.id]);
  used.sort((a, b) => {
    const [x, y] = [uses[a.id], uses[b.id]];
    return sign * ((by === "frequent" ? y.n - x.n : 0) || y.at - x.at) || a.id.localeCompare(b.id);
  });
  const unused = items.filter((i) => !uses[i.id]).sort((a, b) => a.title.localeCompare(b.title, undefined, { sensitivity: "base", numeric: true }) || a.id.localeCompare(b.id));
  return { used, unused };
}
