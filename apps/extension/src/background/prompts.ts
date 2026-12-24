/**
 * The sign-in bar and the "finish signing in" pill (content/index.ts) need a little memory between pages:
 *  - which login was started in a tab, when a sign-in has two steps (username first, password on the next page);
 *  - which sites' bars the person closed in a tab;
 *  - whether the "what's new" card has been shown.
 * It lives in session storage (gone when the browser closes), keyed by tab, and only counts for the same site.
 */
import { parseUrl, registrableDomain } from "../shared/match.ts";

interface Pending {
  itemId: string;
  accountId?: string;
  /** "Open and fill": the whole login, not just the second step */
  open?: boolean;
  site: string;
  until: number;
}
interface Memory {
  pending: Record<number, Pending>;
  dismissed: Record<number, string[]>;
}

const FINISH_MS = 3 * 60_000;
/** change the id to show the card again for a new feature */
export const ANNOUNCEMENT_ID = "sign-in-bar-1";

const store = chrome.storage.session;
async function load(): Promise<Memory> {
  const r = (await store.get("bar").catch(() => ({}))) as { bar?: Memory };
  const m = r.bar ?? { pending: {}, dismissed: {} };
  const now = Date.now();
  for (const [tab, p] of Object.entries(m.pending)) if (p.until < now) delete m.pending[Number(tab)];
  return m;
}
const save = (m: Memory) => store.set({ bar: m }).catch(() => {});

/** the site (registrable domain) a page belongs to; "" when it has none worth matching */
function siteOf(url: string): string {
  const host = parseUrl(url)?.hostname ?? "";
  return host ? registrableDomain(host) : "";
}

export type BarRequest =
  | { op: "finish-set"; itemId: string; accountId?: string }
  | { op: "finish-get" }
  | { op: "finish-clear" }
  | { op: "dismissed" }
  | { op: "dismiss" }
  | { op: "announce" };

export async function handleBar(m: BarRequest, tabId: number | undefined, url: string): Promise<{ itemId?: string | null; accountId?: string; open?: boolean; dismissed?: boolean; announce?: string | null }> {
  const site = siteOf(url);
  if (m.op === "announce") {
    const { announced } = (await chrome.storage.local.get("announced").catch(() => ({}))) as { announced?: string[] };
    if (announced?.includes(ANNOUNCEMENT_ID)) return { announce: null };
    await chrome.storage.local.set({ announced: [...(announced ?? []), ANNOUNCEMENT_ID] }).catch(() => {});
    return { announce: ANNOUNCEMENT_ID };
  }
  if (tabId == null || !site) return { itemId: null, dismissed: false };
  const mem = await load();
  switch (m.op) {
    case "finish-set":
      mem.pending[tabId] = { itemId: m.itemId, accountId: m.accountId, site, until: Date.now() + FINISH_MS };
      await save(mem);
      return {};
    case "finish-get": {
      const p = mem.pending[tabId];
      return p && p.site === site ? { itemId: p.itemId, accountId: p.accountId, open: !!p.open } : { itemId: null };
    }
    case "finish-clear":
      delete mem.pending[tabId];
      await save(mem);
      return {};
    case "dismissed":
      return { dismissed: !!mem.dismissed[tabId]?.includes(site) };
    case "dismiss":
      mem.dismissed[tabId] = [...new Set([...(mem.dismissed[tabId] ?? []), site])];
      await save(mem);
      return {};
  }
}

/** the login to fill once the tab shows its website (only on that site) */
export async function openPending(tabId: number, itemId: string, accountId: string, url: string) {
  const mem = await load();
  mem.pending[tabId] = { itemId, accountId, open: true, site: siteOf(url), until: Date.now() + FINISH_MS };
  await save(mem);
}

/** Did the person choose this login in the popup for the page the tab opened with ("Open and fill")? */
export async function openedFor(tabId: number, itemId: string, url: string): Promise<boolean> {
  const p = (await load()).pending[tabId];
  return !!p?.open && p.itemId === itemId && p.site === siteOf(url);
}

export async function forgetTab(tabId: number) {
  const mem = await load();
  delete mem.pending[tabId];
  delete mem.dismissed[tabId];
  await save(mem);
}
