/**
 * Several signed-in accounts: where each one's data is kept, moving a single-account install over, and which account a
 * request is about. No extension APIs here, so it's unit-tested (accounts.test.ts).
 */

/** chrome.storage.local "accounts": the signed-in accounts in the order they were added */
export interface Registry {
  v: 1;
  ids: string[];
  /** the account the popup last showed */
  active: string | null;
}

/** every account's entries (storage.local and storage.session) are named after its id on this device */
export const accountKey = (id: string, name: string) => `acct:${id}:${name}`;

/** storage.local entries of a single-account install (0.5 and earlier) */
export const OLD_LOCAL = ["config", "offline", "offlineSyncedAt", "prefs"] as const;
/** … and of its session (storage.session) */
export const OLD_SESSION = ["sess", "cache", "pkIndex"] as const;

export interface Migration {
  /** written first, in one go … */
  local: Record<string, unknown>;
  session: Record<string, unknown>;
  registry: Registry;
  /** … and only then are the old names removed, so stopping half-way loses nothing */
  signInServer: string | null;
}

/**
 * Renames what a single-account install kept so that it becomes the first account: still signed in, with its offline
 * copy, preferences and (if the browser wasn't restarted) session. Null: nothing to move.
 */
export function migrate(local: Record<string, unknown>, session: Record<string, unknown>, id: string): Migration | null {
  const config = local.config as { email?: string | null; serverUrl?: string } | undefined;
  if (!config || typeof config !== "object") return null;
  const signInServer = typeof config.serverUrl === "string" ? config.serverUrl : null;
  // signed out: only the server's address was kept, for the next sign-in
  if (!config.email) return { local: {}, session: {}, registry: { v: 1, ids: [], active: null }, signInServer };
  const move = (from: Record<string, unknown>, names: readonly string[]) => Object.fromEntries(names.filter((n) => from[n] !== undefined).map((n) => [accountKey(id, n), from[n]]));
  return { local: move(local, OLD_LOCAL), session: move(session, OLD_SESSION), registry: { v: 1, ids: [id], active: id }, signInServer };
}

export function readRegistry(raw: unknown): Registry | null {
  const r = raw as Partial<Registry> | undefined;
  if (!r || r.v !== 1 || !Array.isArray(r.ids)) return null;
  const ids = [...new Set(r.ids.filter((x): x is string => typeof x === "string" && !!x))];
  return { v: 1, ids, active: ids.includes(r.active ?? "") ? r.active! : null };
}

export interface HolderRules<A> {
  server(a: A): string;
  /** more is better: what the account may do with the item */
  rights(a: A): number;
}

/**
 * The same item can be in two accounts: both may be members of one shared vault. It's shown once, through the account
 * that may do the most with it. Accounts come in order (the one new items are saved to first); an account on another
 * server never takes over an item an earlier account has, whatever id that server gives its own.
 */
export function pickHolder<A>(holders: readonly A[], rules: HolderRules<A>): A | null {
  const first = holders[0];
  if (first === undefined) return null;
  return holders.reduce((best, a) => (rules.server(a) === rules.server(first) && rules.rights(a) > rules.rights(best) ? a : best), first);
}

/** The accounts with the one new items go to first, the others as they were added. */
export function saveOrder<A extends { id: string }>(accounts: readonly A[], defaultId: string): A[] {
  return [...accounts].sort((a, b) => Number(b.id === defaultId) - Number(a.id === defaultId));
}

/** Auto-lock minutes for an account: the person's setting, capped by the account's policy. 0 = never. */
export const lockAfter = (mine: number, policy: number | null): number => (!policy ? mine : mine === 0 ? policy : Math.min(mine, policy));

/** The shortest idle time any account locks after (the browser reports only one); null: none locks by itself. */
export function shortestLock(minutes: readonly number[]): number | null {
  const some = minutes.filter((m) => m > 0);
  return some.length ? Math.min(...some) : null;
}
