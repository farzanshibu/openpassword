/**
 * Filling logins into pages and the save / update prompts ("Save in OpenPassword?", "Update password?",
 * "Save card?", "Update address?"…). Cards and addresses themselves are in forms.ts.
 */
import { getOtpField, getPassword, getUsername, newId, newItem, normalizeUrl, parseOtp, totp, withHistory, type Field, type Item } from "@openpassword/core";
import type { CardData, IdentityData } from "../shared/formfields.ts";
import type { FrameRef } from "../shared/frames.ts";
import { displayHost, isLoginLike, itemMatch, matchingLogins, parseUrl, registrableDomain, summarize, websiteFor, type LoginSummary } from "../shared/match.ts";
import { ExtError, type FillData, type PromptInfo, type TabMsg } from "../shared/messages.ts";
import { openPending } from "./prompts.ts";
import { S, addNeverSave, canEdit, createItem, markUsed, neverSaveHosts, onLock, onVaultsGone, phase, prefs, reportUsage, saveVault, serverOrigin, updateItem, type SaveKind } from "./session.ts";
import { t } from "@openpassword/core/i18n/index";

/**
 * The sending frame's URL as Chrome reports it. Frames with an opaque origin (sandboxed iframes,
 * data: URLs) and frames whose URL doesn't belong to their origin (about:srcdoc etc.) get nothing.
 */
export function senderUrl(sender: chrome.runtime.MessageSender): string {
  if (sender.origin === "null") return "";
  const url = sender.url ?? sender.tab?.url ?? "";
  const u = parseUrl(url);
  if (!u || (sender.origin && u.origin !== sender.origin)) return "";
  return url;
}

export function senderOrigin(sender: chrome.runtime.MessageSender): string {
  return parseUrl(senderUrl(sender))?.origin ?? "";
}

export function isAppOrigin(origin: string): boolean {
  return !!origin && origin === serverOrigin();
}

export function loginsFor(url: string): Item[] {
  return matchingLogins(Object.values(S.items), url, S.lastUsed);
}

export async function matchesFor(url: string): Promise<LoginSummary[]> {
  await prefs(); // usage ranking
  return loginsFor(url).map(summarize);
}

async function currentOtp(item: Item): Promise<string | null> {
  const f = getOtpField(item);
  const p = f ? parseOtp(f.value) : null;
  return p ? (await totp(p)).code : null;
}

export async function fillDataFor(item: Item): Promise<FillData> {
  await markUsed(item.id);
  const data = { username: getUsername(item), password: getPassword(item), otp: await currentOtp(item) };
  reportUsage(item.id, "fill", data.password ? "password" : data.username ? "username" : "other");
  return data;
}

/** Credentials for a content script: only for items that match the frame's own URL. */
export async function fillForSender(sender: chrome.runtime.MessageSender, itemId: string): Promise<FillData> {
  const item = S.items[itemId];
  if (!item) throw new ExtError(t("That item no longer exists."));
  if (!itemMatch(item, senderUrl(sender))) throw new ExtError(t("This login isn't saved for this website."), "mismatch");
  return fillDataFor(item);
}

export interface FrameInfo extends FrameRef {
  /** missing where the browser has no document ids (Firefox, Safari): the content script checks `origin` instead */
  documentId?: string;
  url: string;
}

/** The tab's frames with trustworthy URLs (opaque-origin frames are left out). */
export async function tabFrames(tabId: number): Promise<FrameInfo[]> {
  const res = await chrome.scripting.executeScript({
    target: { tabId, allFrames: true },
    func: () => ({
      href: location.href,
      origin: location.origin,
      secure: window.isSecureContext,
      focused: document.hasFocus() && !(document.activeElement instanceof HTMLIFrameElement || document.activeElement instanceof HTMLFrameElement),
    }),
  });
  const out: FrameInfo[] = [];
  for (const r of res ?? []) {
    const v = r?.result as { href: string; origin: string; secure: boolean; focused: boolean } | undefined;
    if (!v || typeof r.frameId !== "number" || v.origin === "null" || parseUrl(v.href)?.origin !== v.origin) continue;
    out.push({ frameId: r.frameId, documentId: r.documentId || undefined, url: v.href, origin: v.origin, secure: !!v.secure, focused: !!v.focused });
  }
  return out;
}

export async function sendToFrame<T = { filled?: number }>(tabId: number, f: FrameInfo, msg: TabMsg): Promise<T | undefined> {
  try {
    // bound to the document we checked (Chrome), so a frame that navigated meanwhile gets nothing;
    // elsewhere the content script compares `msg.origin` with its own
    return (await chrome.tabs.sendMessage(tabId, msg, f.documentId ? { documentId: f.documentId } : { frameId: f.frameId })) as T | undefined;
  } catch {
    return undefined; // no content script there
  }
}

const filledIn = async (tabId: number, f: FrameInfo, msg: TabMsg) => (await sendToFrame(tabId, f, msg))?.filled ?? 0;

/** Fill from the popup: only frames whose own URL matches the item's websites. */
export async function fillTab(tabId: number, itemId: string): Promise<number> {
  const item = S.items[itemId];
  if (!item) throw new ExtError(t("That item no longer exists."));
  const targets = (await tabFrames(tabId)).filter((f) => itemMatch(item, f.url));
  if (!targets.length) throw new ExtError(t("This login isn't saved for this website. Add the website to the item in OpenPassword to fill it here."), "mismatch");
  const data = await fillDataFor(item);
  let filled = 0;
  for (const f of targets) filled += await filledIn(tabId, f, { type: "bg:fill", data, origin: f.origin, signIn: S.settings.autoSignIn });
  return filled;
}

/** Opens a login's website in a new tab; the content script there asks for the login once it sees the form. */
export async function openAndFill(itemId: string): Promise<void> {
  const item = S.items[itemId];
  const site = item && isLoginLike(item) ? item.websites.find((w) => w.url && w.autofill !== "never") : undefined;
  const url = site ? parseUrl(normalizeUrl(site.url)) : null;
  if (!url || !/^https?:$/.test(url.protocol)) throw new ExtError(t("This login has no website to open."));
  const tab = await chrome.tabs.create({ url: url.href });
  if (tab.id != null) await openPending(tab.id, itemId, url.href);
}

/**
 * The website a pasted password is saved for, when it isn't saved for the page it's being pasted into (nor for
 * another host of the same site). Archived items and other categories count too.
 */
export function savedElsewhere(url: string, password: string): string | null {
  const here = parseUrl(url);
  if (phase() !== "unlocked" || !S.settings.pasteWarning || !here || password.length < 4) return null;
  let found: string | null = null;
  for (const item of Object.values(S.items)) {
    if (item.trashedAt || getPassword(item) !== password) continue;
    for (const w of item.websites) {
      const site = parseUrl(normalizeUrl(w.url));
      if (!w.url || !site) continue;
      if (site.hostname === here.hostname || registrableDomain(site.hostname) === registrableDomain(here.hostname)) return null;
      found ??= displayHost(site.href);
    }
  }
  return found;
}

/** A generated password goes to the focused frame only (the top frame when nothing has focus). */
export async function fillPasswordInTab(tabId: number, password: string): Promise<number> {
  const all = await tabFrames(tabId);
  const target = all.find((f) => f.focused && f.frameId !== 0) ?? all.find((f) => f.frameId === 0);
  return target ? filledIn(tabId, target, { type: "bg:fillPassword", password }) : 0;
}

// ───────────────────────────── save / update prompts ─────────────────────────────

/** Nowhere to put a new item: every vault I have is shared without Create items (e.g. a guest's only vault). */
export const noSaveVault = () =>
  new ExtError(t("You can't add items to any of your vaults. Ask someone who manages a vault to let you create items in it."), "forbidden");

export interface PendingPrompt extends Omit<PromptInfo, "offline" | "type"> {
  type: SaveKind;
  tabId: number;
  /** login: the frame's origin; card / identity: the top page's */
  origin: string;
  url: string;
  /** login */
  password: string;
  /** the item to update, null to create one */
  itemId: string | null;
  card?: CardData;
  identity?: IdentityData;
  createdAt: number;
}

const PROMPT_TTL = 3 * 60_000;
/** per tab: at most one prompt of each type, shown one after the other */
const prompts = new Map<number, PendingPrompt[]>();
/** usernames typed on a first step ("enter your email") so the password step can pair with them */
const stepUsernames = new Map<number, { origin: string; username: string; at: number }>();
let restored: Promise<void> | null = null;

export function restorePrompts() {
  restored ??= chrome.storage.session.get("prompts").then((r) => {
    for (const p of (r.prompts as PendingPrompt[] | undefined) ?? []) {
      if (Date.now() - p.createdAt >= PROMPT_TTL) continue;
      const q = { ...p, type: p.type ?? "login" };
      prompts.set(q.tabId, [...(prompts.get(q.tabId) ?? []).filter((x) => x.type !== q.type), q]);
    }
  });
  return restored;
}

async function persistPrompts() {
  await chrome.storage.session.set({ prompts: [...prompts.values()].flat() });
}

const livePrompts = (tabId: number) => (prompts.get(tabId) ?? []).filter((p) => Date.now() - p.createdAt < PROMPT_TTL);
const promptOf = (tabId: number, type: SaveKind) => livePrompts(tabId).find((p) => p.type === type);

/** Queues a prompt for its tab (replacing one of the same type) and shows it in the top frame. */
export async function queuePrompt(p: PendingPrompt, fromFrameId: number | undefined): Promise<PromptInfo> {
  prompts.set(p.tabId, [...livePrompts(p.tabId).filter((x) => x.type !== p.type), p]);
  await persistPrompts();
  const first = livePrompts(p.tabId)[0];
  // the top frame shows the banner (the form may live in an iframe)
  if (fromFrameId && first) chrome.tabs.sendMessage(p.tabId, { type: "bg:showPrompt", prompt: publicPrompt(first) } satisfies TabMsg, { frameId: 0 }).catch(() => {});
  return publicPrompt(first ?? p);
}

onLock(() => {
  prompts.clear();
  stepUsernames.clear();
});

// vaults hidden by Travel Mode (or no longer shared): prompts about their items go (they name the item)
onVaultsGone(async () => {
  await restorePrompts();
  let changed = false;
  for (const [tabId, list] of prompts) {
    const keep = list.filter((p) => !p.itemId || !!S.items[p.itemId]);
    if (keep.length !== list.length) {
      changed = true;
      if (keep.length) prompts.set(tabId, keep);
      else prompts.delete(tabId);
    }
  }
  if (changed) await persistPrompts();
});

chrome.tabs.onRemoved.addListener((tabId) => {
  stepUsernames.delete(tabId);
  if (prompts.delete(tabId)) void persistPrompts();
});

export const publicPrompt = (p: PendingPrompt): PromptInfo => ({
  id: p.id,
  type: p.type,
  kind: p.kind,
  host: p.host,
  username: p.username,
  itemTitle: p.itemTitle,
  rows: p.rows,
  provider: p.provider,
  account: p.account,
  accounts: p.accounts,
  offline: S.offline,
});

export async function captured(
  sender: chrome.runtime.MessageSender,
  c: { username: string; password: string; oldPassword?: string; usernameOnly?: boolean },
): Promise<PromptInfo | null> {
  await restorePrompts();
  const tabId = sender.tab?.id;
  const url = senderUrl(sender);
  const origin = senderOrigin(sender);
  if (tabId == null || !/^https?:/.test(url) || isAppOrigin(origin)) return null;
  if (!S.settings.offerToSave || phase() !== "unlocked") return null;
  const host = displayHost(url);
  if ((await neverSaveHosts()).includes(host)) return null;
  let username = c.username.trim();
  if (c.usernameOnly || !c.password) {
    if (username) stepUsernames.set(tabId, { origin, username, at: Date.now() });
    return null;
  }
  const step = stepUsernames.get(tabId);
  if (!username && step && step.origin === origin && Date.now() - step.at < 10 * 60_000) username = step.username;

  const logins = loginsFor(url);
  const sameUser = logins.filter((i) => getUsername(i).toLowerCase() === username.toLowerCase());
  let kind: "save" | "update" = "save";
  let target: Item | null = null;
  if (c.oldPassword) {
    // change-password form: update the login whose password was the old one (if I may edit it)
    target = (sameUser.length ? sameUser : logins).find((i) => getPassword(i) === c.oldPassword && canEdit(i)) ?? null;
    if (target) kind = "update";
  }
  if (!target && sameUser.length) {
    if (sameUser.some((i) => getPassword(i) === c.password)) return null; // already saved
    // logins in vaults without Edit items aren't offered for updating (saving a new one still is)
    target = sameUser.find(canEdit) ?? null;
    if (target) kind = "update";
  }
  if (!target && !username && logins.some((i) => getPassword(i) === c.password)) return null;
  if (target && getPassword(target) === c.password) return null;
  if (!target && !saveVault()) return null; // no vault I can create items in (e.g. a guest with a view-only vault)

  const prev = promptOf(tabId, "login");
  if (prev && prev.kind === kind && prev.username === username && prev.password === c.password && prev.origin === origin) return publicPrompt(livePrompts(tabId)[0] ?? prev);
  const p: PendingPrompt = {
    id: newId(),
    type: "login",
    kind,
    host,
    username: username || (target ? getUsername(target) : ""),
    itemTitle: target?.title ?? null,
    tabId,
    origin,
    url,
    password: c.password,
    itemId: target?.id ?? null,
    createdAt: Date.now(),
  };
  return queuePrompt(p, sender.frameId);
}

export async function pendingPrompt(sender: chrome.runtime.MessageSender): Promise<PromptInfo | null> {
  await restorePrompts();
  const tabId = sender.tab?.id;
  if (tabId == null || sender.frameId) return null;
  const p = livePrompts(tabId)[0];
  if (!p || phase() !== "unlocked") return null;
  // only on the same site the credentials were typed into (e.g. after the post-login redirect):
  // same scheme and registrable domain (login.example.co.uk → www.example.co.uk is fine, other.co.uk isn't)
  const here = parseUrl(senderUrl(sender));
  const there = parseUrl(p.url);
  if (!here || !there || here.protocol !== there.protocol || registrableDomain(here.hostname) !== registrableDomain(there.hostname)) return null;
  return publicPrompt(p);
}

function setField(item: Item, purpose: "USERNAME" | "PASSWORD", value: string) {
  const f = item.sections.flatMap((s) => s.fields).find((x) => x.purpose === purpose);
  if (f) f.value = value;
  else {
    const field: Field =
      purpose === "USERNAME"
        ? { id: newId(), type: "text", label: "username", value, purpose }
        : { id: newId(), type: "concealed", label: "password", value, purpose };
    item.sections[0].fields.push(field);
  }
}

/** saves the other kinds of prompt: cards and identities (forms.ts), sign-in methods (social.ts) */
type Saver = (p: PendingPrompt, opts: { account?: string }) => Promise<{ title?: string }>;
const savers: Partial<Record<SaveKind, Saver>> = {};
export const onSavePrompt = (kinds: SaveKind[], fn: Saver) => kinds.forEach((k) => (savers[k] = fn));

export async function promptAction(
  sender: chrome.runtime.MessageSender,
  id: string,
  action: "save" | "update" | "dismiss" | "never",
  opts: { account?: string } = {},
): Promise<{ title?: string; next?: PromptInfo | null }> {
  await restorePrompts();
  const tabId = sender.tab?.id;
  const p = tabId != null ? livePrompts(tabId).find((x) => x.id === id) : undefined;
  if (!p) throw new ExtError(t("This prompt has expired."));
  const done = async () => {
    prompts.set(p.tabId, livePrompts(p.tabId).filter((x) => x.id !== p.id));
    if (!prompts.get(p.tabId)?.length) prompts.delete(p.tabId);
    await persistPrompts();
    const next = livePrompts(p.tabId)[0];
    return next ? publicPrompt(next) : null;
  };
  if (action === "dismiss") return { next: await done() };
  if (action === "never") {
    await addNeverSave(p.host, p.type);
    return { next: await done() };
  }
  if (phase() !== "unlocked") throw new ExtError(t("Unlock OpenPassword first."), "locked");
  if (p.type !== "login") {
    const save = savers[p.type];
    if (!save) throw new ExtError(t("This prompt has expired."));
    const r = await save(p, opts);
    return { ...r, next: await done() };
  }
  if (p.kind === "update" && p.itemId && S.items[p.itemId]) {
    const saved = await updateItem(p.itemId, (cur) => {
      const next = structuredClone(cur);
      setField(next, "PASSWORD", p.password);
      if (p.username && !getUsername(next)) setField(next, "USERNAME", p.username);
      return withHistory(cur, next, S.config.userId ?? undefined);
    });
    return { title: saved.title, next: await done() };
  }
  const vault = saveVault();
  if (!vault) throw noSaveVault();
  const item = newItem("LOGIN", vault.id, S.config.userId ?? undefined);
  item.title = p.host;
  setField(item, "USERNAME", p.username);
  setField(item, "PASSWORD", p.password);
  item.websites = [websiteFor(p.origin)];
  const saved = await createItem(item);
  return { title: saved.title, next: await done() };
}

// ───────────────────────────── "Save login" from the popup ─────────────────────────────

/**
 * Saves the login typed into the tab's page — the focused frame first, then the others (each frame reports
 * only its own fields, and only frames of websites are asked). A saved login for the same site and username
 * gets the new password (old one kept in history); with nothing typed, the site is saved as a new login.
 */
export async function saveLoginFromTab(tabId: number): Promise<{ title: string; itemId: string; updated: boolean }> {
  if (phase() !== "unlocked") throw new ExtError(t("OpenPassword is locked."), "locked");
  const frames = (await tabFrames(tabId)).filter((f) => /^https?:/.test(f.url) && !isAppOrigin(f.origin));
  if (!frames.length) throw new ExtError(t("OpenPassword can only save logins for websites."));
  const ordered = [...frames.filter((f) => f.focused), ...frames.filter((f) => !f.focused && f.frameId === 0), ...frames.filter((f) => !f.focused && f.frameId !== 0)];
  let got: { frame: FrameInfo; username: string; password: string } | null = null;
  for (const f of ordered) {
    const r = await sendToFrame<{ username: string; password: string }>(tabId, f, { type: "bg:collectLogin", origin: f.origin });
    if (!r || (!r.password && !r.username)) continue;
    if (!got || (!got.password && r.password)) got = { frame: f, username: r.username.trim(), password: r.password };
    if (r.password) break;
  }
  const frame = got?.frame ?? frames.find((f) => f.frameId === 0) ?? frames[0];
  const username = got?.username ?? "";
  const password = got?.password ?? "";
  const sameUser = username ? loginsFor(frame.url).filter((i) => getUsername(i).toLowerCase() === username.toLowerCase()) : [];
  // already saved as typed (anywhere I can see it), or a login I may edit; otherwise a new login
  const same = sameUser.find((i) => !password || getPassword(i) === password) ?? sameUser.find(canEdit);
  if (same) {
    if (!password || getPassword(same) === password) return { title: same.title, itemId: same.id, updated: false };
    const saved = await updateItem(same.id, (cur) => {
      const next = structuredClone(cur);
      setField(next, "PASSWORD", password);
      return withHistory(cur, next, S.config.userId ?? undefined);
    });
    return { title: saved.title, itemId: saved.id, updated: true };
  }
  const vault = saveVault();
  if (!vault) throw noSaveVault();
  const item = newItem("LOGIN", vault.id, S.config.userId ?? undefined);
  item.title = displayHost(frame.url);
  setField(item, "USERNAME", username);
  setField(item, "PASSWORD", password);
  item.websites = [websiteFor(new URL(frame.url).origin)];
  const saved = await createItem(item);
  return { title: saved.title, itemId: saved.id, updated: false };
}
