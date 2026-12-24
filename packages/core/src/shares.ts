/** The share links an item had: kept with the item (encrypted), so it can say who got what after they expire. */
import type { ShareMeta } from "./types.ts";

export const SHARE_HISTORY_LIMIT = 20;

/** What GET /api/shares says about a link I made. */
export interface ShareState {
  id: string;
  views: number;
  revoked: boolean;
}

/** `shares` with a new link in front, keeping the latest ones (also expired and deleted ones). */
export const addShare = (shares: readonly ShareMeta[] | undefined, meta: ShareMeta): ShareMeta[] => [meta, ...(shares ?? []).filter((s) => s.id !== meta.id)].slice(0, SHARE_HISTORY_LIMIT);

/**
 * `shares` after deleting some links. They stay listed, but without their secret, and end now: apps that only know
 * expiry dates treat them as gone too.
 */
export const endShares = (shares: readonly ShareMeta[] | undefined, ids: readonly string[], now = Date.now()): ShareMeta[] =>
  (shares ?? []).map((s) => (ids.includes(s.id) ? { ...s, key: "", expiresAt: Math.min(s.expiresAt, now) } : s));

export type ShareStatus = "active" | "used" | "expired" | "deleted";

/** `state`: the server's side, when it's known (only for links I made, and online). */
export function shareStatus(s: ShareMeta, state?: ShareState, now = Date.now()): ShareStatus {
  if (!s.key || state?.revoked) return "deleted";
  if (s.oneTime && (state?.views ?? 0) > 0) return "used";
  return s.expiresAt <= now ? "expired" : "active";
}
