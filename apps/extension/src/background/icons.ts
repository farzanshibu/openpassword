/**
 * Website logos from your OpenPassword server (GET /api/icons?domain=…): the server fetches and caches sites'
 * icons, so the extension never contacts websites itself and the page never learns which logos are shown.
 *
 * Cached as data: URLs in memory and in chrome.storage.session (memory only, cleared when OpenPassword locks) —
 * never in storage.local, since the list of domains says which sites are in the vault. A 404 is remembered
 * for a day; 403 "icons_disabled" (the account's policy) turns lookups off until the next sign-in.
 *
 * With several accounts, a server is only asked about sites in its own account: another account's server must not
 * learn them. The cache is kept per account, and an account's part goes when it locks.
 */
import { iconDomain, signInMethods, toB64 } from "@openpassword/core";
import { providerIconDomain } from "@openpassword/core/social-login";
import { onLock, onVaultsGone, phase, unlockedAccounts, type Account } from "./session.ts";

type Entry = { d: string | null; t: number };
const KEY = "icons";
const MISS_TTL = 864e5;
const HIT_TTL = 7 * 864e5;
const MAX_BYTES = 256 * 1024;
const MAX_ENTRIES = 400;
const TYPES = new Set(["image/png", "image/x-icon", "image/vnd.microsoft.icon", "image/jpeg", "image/gif", "image/webp"]);

let mem: Map<string, Entry> | null = null;
let loading: Promise<Map<string, Entry>> | null = null;
/** the account's policy said no, for these session tokens */
const disabledFor = new Set<string>();
const entryKey = (acc: Account, domain: string) => `${acc.id}|${domain}`;
const inflight = new Map<string, Promise<string | null>>();

/** what an account's vaults have goes with it: when it locks, and when vaults go away (Travel Mode hid them, or they're no longer shared) */
async function forget(acc: Account) {
  const cache = await load();
  for (const k of cache.keys()) if (k.startsWith(`${acc.id}|`)) cache.delete(k);
  for (const k of inflight.keys()) if (k.startsWith(`${acc.id}|`)) inflight.delete(k);
  await chrome.storage.session.set({ [KEY]: Object.fromEntries(cache) }).catch(() => {});
}
onLock(forget);
onVaultsGone(forget);

/** at most a few lookups at a time (the server rate-limits icon fetches) */
let running = 0;
const queue: (() => void)[] = [];
async function slot<T>(fn: () => Promise<T>): Promise<T> {
  if (running >= 4) await new Promise<void>((r) => queue.push(r));
  running++;
  try {
    return await fn();
  } finally {
    running--;
    queue.shift()?.();
  }
}

function load(): Promise<Map<string, Entry>> {
  if (mem) return Promise.resolve(mem);
  loading ??= chrome.storage.session
    .get([KEY, "iconsOff"])
    .then((r) => {
      mem = new Map(Object.entries((r[KEY] as Record<string, Entry> | undefined) ?? {}));
      for (const x of Array.isArray(r.iconsOff) ? (r.iconsOff as string[]) : []) disabledFor.add(x);
      return mem;
    })
    .catch(() => (mem = new Map()));
  return loading;
}

let saveTimer: ReturnType<typeof setTimeout> | null = null;
function persistSoon() {
  if (saveTimer) return;
  saveTimer = setTimeout(() => {
    saveTimer = null;
    if (!mem) return;
    // newest first, bounded (storage.session has a 10 MB quota)
    const entries = [...mem.entries()].sort((a, b) => b[1].t - a[1].t).slice(0, MAX_ENTRIES);
    mem = new Map(entries);
    void chrome.storage.session.set({ [KEY]: Object.fromEntries(entries) }).catch(() => chrome.storage.session.remove(KEY).catch(() => {}));
  }, 500);
}

const fresh = (e: Entry | undefined) => !!e && Date.now() - e.t < (e.d ? HIT_TTL : MISS_TTL);

async function fetchIcon(acc: Account, domain: string): Promise<string | null | undefined> {
  const token = acc.api?.token;
  if (!token || acc.offline || disabledFor.has(token)) return undefined;
  let res: Response;
  try {
    res = await fetch(`${acc.config.serverUrl}/api/icons?domain=${encodeURIComponent(domain)}`, {
      headers: { authorization: `Bearer ${token}` },
      credentials: "omit",
      // not the browser's HTTP cache: it's on disk (domains = the vault's sites) and would outlive a policy change
      cache: "no-store",
      signal: AbortSignal.timeout(10_000),
    });
  } catch {
    return undefined; // offline or slow: try again later, don't remember
  }
  if (res.status === 404) return null;
  if (res.status === 403) {
    const body = (await res.json().catch(() => null)) as { code?: string } | null;
    if (body?.code === "icons_disabled") {
      disabledFor.add(token);
      void chrome.storage.session.set({ iconsOff: [...disabledFor].slice(-20) }).catch(() => {});
    }
    return undefined;
  }
  if (!res.ok) return undefined;
  const type = (res.headers.get("content-type") ?? "").split(";")[0].trim().toLowerCase();
  if (!TYPES.has(type)) return null;
  const buf = new Uint8Array(await res.arrayBuffer());
  if (!buf.length || buf.length > MAX_BYTES) return null;
  return `data:${type};base64,${toB64(buf)}`;
}

/** The sites (and sign-in providers) an account's items are about. */
function domainsOf(acc: Account): Set<string> {
  const out = new Set<string | null>();
  for (const item of Object.values(acc.items)) {
    for (const w of item.websites) out.add(iconDomain(w.url));
    for (const m of signInMethods(item, acc.items)) out.add(providerIconDomain(m.provider));
  }
  return out as Set<string>;
}

/** Logos for these domains (from cache, else from the server of an account that has the site); null where there's none or icons are off. */
export async function iconsFor(domains: string[]): Promise<Record<string, string | null>> {
  const out: Record<string, string | null> = {};
  if (phase() !== "unlocked") return out;
  const cache = await load();
  const want = [...new Set(domains.filter((d) => typeof d === "string" && /^[a-z0-9.-]{1,253}$/.test(d)))].slice(0, 60);
  const open = unlockedAccounts();
  const sites = open.length > 1 ? open.map((acc) => ({ acc, has: domainsOf(acc) })) : null;
  await Promise.all(
    want.map(async (d) => {
      out[d] = null;
      for (const acc of sites ? sites.filter((s) => s.has.has(d)).map((s) => s.acc) : open) if ((out[d] = await iconFrom(acc, d, cache))) return;
    }),
  );
  return out;
}

async function iconFrom(acc: Account, d: string, cache: Map<string, Entry>): Promise<string | null> {
  const k = entryKey(acc, d);
  const hit = cache.get(k);
  if (fresh(hit)) return hit!.d;
  let p = inflight.get(k);
  if (!p) {
    p = slot(() => fetchIcon(acc, d))
      .then((r) => {
        if (r === undefined) return hit?.d ?? null; // not known now: keep whatever we had
        if (!acc.ring) return null; // locked meanwhile
        cache.set(k, { d: r, t: Date.now() });
        persistSoon();
        return r;
      })
      .finally(() => inflight.delete(k));
    inflight.set(k, p);
  }
  return p;
}
