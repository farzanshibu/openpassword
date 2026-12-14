/**
 * OpenPassword's UI inside pages runs in an extension-origin iframe (frame.html, src/frame/frame.ts): the page
 * can't read it, style its contents or send it events. The content script only places and sizes the frame.
 *
 *   content script ── cs:uiOpen(spec) ──▶ background (session id + secret) ◀── ui:get(sid) ── frame
 *   frame ── ui:result ──▶ background ── bg:uiResult ──▶ content script (runs the choice)
 *   content script ── postMessage(secret, update / key) ──▶ frame   (addressed to the extension origin only)
 *
 * Item titles and usernames travel only through extension messaging, never through the page's DOM.
 *
 * Cards and identities: a choice in the inline menu fills only when the frame could verify that it was fully
 * visible and on top when clicked (IntersectionObserver v2, Chrome); otherwise — or when the browser can't
 * verify it (Firefox, Safari) — a small extension window asks to confirm, which no page can cover or fake.
 *
 * Sessions live in memory and chrome.storage.session (a save prompt can outlive a sleeping service worker),
 * and are dropped when OpenPassword locks or the tab closes.
 */
import { newId, randomBytes, toB64Url } from "@openpassword/core";
import { formFillTargets } from "../shared/frames.ts";
import { displayHost } from "../shared/match.ts";
import { ExtError, type TabMsg, type UiResult, type UiSpec } from "../shared/messages.ts";
import { tabFrames } from "./autofill.ts";
import { onLock, onVaultsGone } from "./session.ts";
import { t } from "@openpassword/core/i18n/index";

interface Session {
  sid: string;
  /** shared by the content script and its frame: authenticates the content script's postMessages to the frame */
  token: string;
  tabId: number;
  frameId: number;
  /** the page the UI was opened on (for the confirmation window) */
  url: string;
  spec: UiSpec;
  at: number;
}
interface Confirm {
  cid: string;
  sid: string;
  row: number;
  at: number;
}

const KEY = "uiSessions";
const TTL = 30 * 60_000;
const sessions = new Map<string, Session>();
const confirms = new Map<string, Confirm>();
let restored: Promise<void> | null = null;

function restore() {
  restored ??= chrome.storage.session
    .get(KEY)
    .then((r) => {
      const v = r[KEY] as { s?: Session[]; c?: Confirm[] } | undefined;
      for (const s of v?.s ?? []) if (Date.now() - s.at < TTL) sessions.set(s.sid, s);
      for (const c of v?.c ?? []) if (Date.now() - c.at < 5 * 60_000) confirms.set(c.cid, c);
    })
    .catch(() => {});
  return restored;
}
const persist = () => chrome.storage.session.set({ [KEY]: { s: [...sessions.values()], c: [...confirms.values()] } }).catch(() => {});

onLock(() => {
  sessions.clear();
  confirms.clear();
  void chrome.storage.session.remove(KEY).catch(() => {});
});
// vaults hidden by Travel Mode (or no longer shared): menus and dialogs may name their items, so they close
onVaultsGone(async () => {
  await restore();
  const tabs = new Set([...sessions.values()].map((s) => s.tabId));
  sessions.clear();
  confirms.clear();
  await chrome.storage.session.remove(KEY).catch(() => {});
  for (const tabId of tabs) chrome.tabs.sendMessage(tabId, { type: "bg:locked" } satisfies TabMsg).catch(() => {});
});
chrome.tabs.onRemoved.addListener((tabId) => {
  let changed = false;
  for (const [k, s] of sessions) if (s.tabId === tabId) changed = sessions.delete(k) || changed;
  if (changed) void persist();
});

const FRAME_URL = () => chrome.runtime.getURL("frame.html");
const EXT_PROTOCOL = new URL(chrome.runtime.getURL("")).protocol;
/** messages from our frame / confirmation window only (Chrome may serve it from a per-session dynamic id) */
function fromFrame(sender: chrome.runtime.MessageSender): boolean {
  if (sender.id !== chrome.runtime.id || !sender.url) return false;
  try {
    const u = new URL(sender.url);
    return u.protocol === EXT_PROTOCOL && u.pathname === "/frame.html";
  } catch {
    return false;
  }
}

// ───────────────────────────── content script side ─────────────────────────────

export async function uiOpen(sender: chrome.runtime.MessageSender, spec: UiSpec): Promise<{ sid: string; token: string }> {
  await restore();
  const tabId = sender.tab?.id;
  if (tabId == null || sender.frameId == null) throw new ExtError(t("No page to show this on."));
  const sid = newId();
  const token = toB64Url(randomBytes(24));
  sessions.set(sid, { sid, token, tabId, frameId: sender.frameId, url: sender.url ?? "", spec, at: Date.now() });
  // a page can't pile up sessions: keep the latest few per frame
  const mine = [...sessions.values()].filter((s) => s.tabId === tabId && s.frameId === sender.frameId).sort((a, b) => b.at - a.at);
  for (const old of mine.slice(8)) sessions.delete(old.sid);
  await persist();
  return { sid, token };
}

function own(sender: chrome.runtime.MessageSender, sid: string): Session {
  const s = sessions.get(sid);
  if (!s || s.tabId !== sender.tab?.id || s.frameId !== sender.frameId) throw new ExtError(t("This OpenPassword window has expired."));
  return s;
}

export async function uiUpdate(sender: chrome.runtime.MessageSender, sid: string, spec: UiSpec) {
  await restore();
  const s = own(sender, sid);
  // (the content script also posts it to the frame directly; this copy is for a frame that loads later)
  s.spec = spec;
  s.at = Date.now();
  await persist();
}

export async function uiClose(sender: chrome.runtime.MessageSender, sid: string) {
  await restore();
  const s = sessions.get(sid);
  if (s && s.tabId === sender.tab?.id && s.frameId === sender.frameId) {
    sessions.delete(sid);
    await persist();
  }
}

// ───────────────────────────── frame side ─────────────────────────────

function frameSession(sender: chrome.runtime.MessageSender, sid: string): Session {
  const s = sessions.get(sid);
  // the frame must be our own page, in the same tab as the content script that opened it
  if (!fromFrame(sender) || !s || s.tabId !== sender.tab?.id) throw new ExtError(t("This OpenPassword window has expired."));
  return s;
}

export async function uiGet(sender: chrome.runtime.MessageSender, sid: string): Promise<{ spec: UiSpec; token: string }> {
  await restore();
  const s = frameSession(sender, sid);
  return { spec: s.spec, token: s.token };
}

const relay = (s: Session, msg: TabMsg) => chrome.tabs.sendMessage(s.tabId, msg, { frameId: s.frameId }).catch(() => {});

export async function uiResult(sender: chrome.runtime.MessageSender, sid: string, result: UiResult, visible: boolean, verified: boolean) {
  await restore();
  const s = frameSession(sender, sid);
  if ("row" in result && s.spec.type === "menu") {
    const row = s.spec.rows.find((r) => r.id === result.row);
    if (!row) return;
    // cards and identities: only with proof the frame was visible and on top, else confirm outside the page
    if ((row.kind === "card" || row.kind === "identity") && !(verified && visible)) return askConfirm(s, row.id);
  }
  relay(s, { type: "bg:uiResult", sid, result, confirmed: false });
}

export async function uiSize(sender: chrome.runtime.MessageSender, sid: string, w: number, h: number) {
  await restore();
  const s = frameSession(sender, sid);
  relay(s, { type: "bg:uiSize", sid, w: Math.max(0, Math.min(2000, Math.round(w))), h: Math.max(0, Math.min(2000, Math.round(h))) });
}

// ───────────────────────────── confirmation window ─────────────────────────────

async function askConfirm(s: Session, row: number) {
  const cid = newId();
  confirms.set(cid, { cid, sid: s.sid, row, at: Date.now() });
  await persist();
  await chrome.windows.create({ url: `${FRAME_URL()}?confirm=${cid}`, type: "popup", width: 420, height: 320, focused: true });
}

export async function confirmGet(sender: chrome.runtime.MessageSender, cid: string) {
  await restore();
  const c = confirms.get(cid);
  const s = c && sessions.get(c.sid);
  if (!fromFrame(sender) || !c || !s || s.spec.type !== "menu") throw new ExtError(t("This request has expired."));
  const row = s.spec.rows.find((r) => r.id === c.row)!;
  // which sites would get the data (the frame policy, as when filling)
  const frames = await tabFrames(s.tabId).catch(() => []);
  const plan = formFillTargets(frames, row.kind === "card" ? "card" : "identity", s.frameId);
  const origins = plan.ok ? [...new Set(plan.targets.map((f) => f.origin))] : [];
  return { title: row.title, subtitle: row.subtitle ?? "", kind: row.kind, host: displayHost(frames.find((f) => f.frameId === 0)?.url ?? s.url), origins };
}

export async function confirmDone(sender: chrome.runtime.MessageSender, cid: string, ok: boolean) {
  await restore();
  const c = confirms.get(cid);
  if (!fromFrame(sender) || !c) throw new ExtError(t("This request has expired."));
  confirms.delete(cid);
  await persist();
  const s = sessions.get(c.sid);
  if (!s) return;
  // back to the page the person was on (the confirmation window had the focus)
  const tab = await chrome.tabs.get(s.tabId).catch(() => null);
  if (tab?.windowId != null) await chrome.windows.update(tab.windowId, { focused: true }).catch(() => {});
  if (ok) relay(s, { type: "bg:uiResult", sid: s.sid, result: { row: c.row }, confirmed: true });
}
