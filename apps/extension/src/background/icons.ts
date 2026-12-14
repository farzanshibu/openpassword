/**
 * Website logos from your OpenPassword server (GET /api/icons?domain=…): the server fetches and caches sites'
 * icons, so the extension never contacts websites itself and the page never learns which logos are shown.
 *
 * Cached as data: URLs in memory and in chrome.storage.session (memory only, cleared when OpenPassword locks) —
 * never in storage.local, since the list of domains says which sites are in the vault. A 404 is remembered
 * for a day; 403 "icons_disabled" (the account's policy) turns lookups off until the next sign-in.
 */
import { toB64 } from "@openpassword/core";
import { S, onLock, onVaultsGone, phase } from "./session.ts";

type Entry = { d: string | null; t: number };
const KEY = "icons";
const MISS_TTL = 864e5;
const HIT_TTL = 7 * 864e5;
const MAX_BYTES = 256 * 1024;
const MAX_ENTRIES = 400;
const TYPES = new Set(["image/png", "image/x-icon", "image/vnd.microsoft.icon", "image/jpeg", "image/gif", "image/webp"]);

let mem: Map<string, Entry> | null = null;
let loading: Promise<Map<string, Entry>> | null = null;
/** account policy said no, for this session token */
let disabledFor: string | null = null;
const inflight = new Map<string, Promise<string | null>>();

// the domain list says which sites are in the vault: gone when OpenPassword locks (session.ts also drops the storage key)
onLock(() => {
  inflight.clear();
  mem = new Map();
  loading = null;
});
// …and when vaults go away (Travel Mode hid them, or they're no longer shared): their sites' logos must not stay
// behind, so the cache starts over (logos of the remaining items come back from the server as needed)
onVaultsGone(async () => {
  inflight.clear();
  mem = new Map();
  loading = null;
  await chrome.storage.session.remove(KEY).catch(() => {});
});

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
      disabledFor = (r.iconsOff as string | undefined) ?? null;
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

async function fetchIcon(domain: string): Promise<string | null | undefined> {
  const token = S.api?.token;
  if (!token || S.offline || disabledFor === token) return undefined;
  let res: Response;
  try {
    res = await fetch(`${S.config.serverUrl}/api/icons?domain=${encodeURIComponent(domain)}`, {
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
      disabledFor = token;
      void chrome.storage.session.set({ iconsOff: token }).catch(() => {});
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

/** Logos for these domains (from cache, else from the server); null where there's none or icons are off. */
export async function iconsFor(domains: string[]): Promise<Record<string, string | null>> {
  const out: Record<string, string | null> = {};
  if (phase() !== "unlocked") return out;
  const cache = await load();
  const want = [...new Set(domains.filter((d) => typeof d === "string" && /^[a-z0-9.-]{1,253}$/.test(d)))].slice(0, 60);
  await Promise.all(
    want.map(async (d) => {
      const hit = cache.get(d);
      if (fresh(hit)) {
        out[d] = hit!.d;
        return;
      }
      let p = inflight.get(d);
      if (!p) {
        p = slot(() => fetchIcon(d))
          .then((r) => {
            if (r === undefined) return hit?.d ?? null; // not known now: keep whatever we had
            cache.set(d, { d: r, t: Date.now() });
            persistSoon();
            return r;
          })
          .finally(() => inflight.delete(d));
        inflight.set(d, p);
      }
      out[d] = await p;
    }),
  );
  return out;
}

/** forget everything (sign-out / account switch) */
export async function clearIcons() {
  mem = new Map();
  disabledFor = null;
  await chrome.storage.session.remove([KEY, "iconsOff"]).catch(() => {});
}
