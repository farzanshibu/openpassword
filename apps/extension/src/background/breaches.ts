/**
 * Breach checks for the item open in the popup (Settings, off by default), with the services the web app uses:
 *
 *  - Have I Been Pwned's Pwned Passwords, by k-anonymity: only the first five characters of the password's SHA-1
 *    hash are sent (with padding, so the answer's size says nothing either), and the comparison happens here. The
 *    password and its whole hash never leave the browser.
 *  - the list of breached websites, which your own server fetches and which is compared here too.
 *
 * Answers are kept for a day in chrome.storage.session (memory only) and dropped when OpenPassword locks.
 */
import { analyzeWatchtower, getPassword, sha1Hex, strengthFromBits, type Breach } from "@openpassword/core";
import type { BreachResult } from "../shared/messages.ts";
import { S, findItem, onLock, phase, timedFetch, type Account } from "./session.ts";

const KEY = "breaches";
const TTL = 864e5;
interface Cache {
  /** SHA-1 → times seen */
  pwned: Record<string, { n: number; at: number }>;
  sites?: { list: Breach[]; at: number };
}

const NONE: BreachResult = { pwned: null, site: null };
const session = chrome.storage.session;
onLock((_acc, last) => void (last && session.remove(KEY).catch(() => {})));

const read = async (): Promise<Cache> => ((await session.get(KEY)) as { [KEY]?: Cache })[KEY] ?? { pwned: {} };
/** One change at a time: the two lookups finish at about the same moment, and neither may undo the other's. */
let writing: Promise<void> = Promise.resolve();
const remember = (change: (c: Cache) => void) =>
  (writing = writing.then(async () => {
    const c = await read();
    for (const [h, e] of Object.entries(c.pwned)) if (Date.now() - e.at > TTL) delete c.pwned[h];
    change(c);
    if (phase() === "unlocked") await session.set({ [KEY]: c }).catch(() => {});
  }));

async function timesPwned(password: string): Promise<number | null> {
  const hash = await sha1Hex(password);
  const hit = (await read()).pwned[hash];
  if (hit && Date.now() - hit.at < TTL) return hit.n;
  try {
    const res = await timedFetch(`https://api.pwnedpasswords.com/range/${hash.slice(0, 5)}`, { headers: { "Add-Padding": "true" }, credentials: "omit", cache: "no-store", referrerPolicy: "no-referrer" });
    if (!res.ok) return null;
    const line = (await res.text()).split("\n").find((l) => l.startsWith(`${hash.slice(5)}:`));
    const n = line ? Number(line.trim().split(":")[1]) || 0 : 0;
    await remember((c) => (c.pwned[hash] = { n, at: Date.now() }));
    return n;
  } catch {
    return null; // can't be reached: another time
  }
}

async function breachedSites(acc: Account): Promise<Breach[]> {
  const { sites } = await read();
  if (sites && Date.now() - sites.at < TTL) return sites.list;
  const list = await acc.api?.breaches().catch(() => null);
  if (!list?.length) return sites?.list ?? [];
  await remember((c) => (c.sites = { list, at: Date.now() }));
  return list;
}

export async function breachCheck(itemId: string, accountId?: string): Promise<BreachResult> {
  const held = findItem(itemId, accountId);
  if (!held || !S.settings.breachChecks || held.acc.offline || !held.acc.canViewPasswords(held.item.vaultId)) return NONE;
  const { acc, item } = held;
  const pw = getPassword(item);
  if (!pw) return NONE;
  const [n, breaches] = await Promise.all([timesPwned(pw), breachedSites(acc)]);
  if (acc.items[itemId] !== item) return NONE; // changed or locked meanwhile
  // the same analysis as Watchtower's: it knows when the password was last changed, and which alerts were dismissed
  const r = analyzeWatchtower([item], { strengthOf: () => strengthFromBits(128), pwned: new Map([[pw, n ?? 0]]), breaches });
  const b = r.breachOf.get(item.id);
  return { pwned: n === null ? null : r.alerts.vulnerable.length ? n : 0, site: b ? { title: b.title, date: b.breachDate } : null };
}
