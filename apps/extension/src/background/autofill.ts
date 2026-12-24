/**
 * Filling logins into pages and the save / update prompts ("Save in OpenPassword?", "Update password?",
 * "Save card?", "Update address?"…). Cards and addresses themselves are in forms.ts.
 */
import { getOtpField, getPassword, getUsername, newId, newItem, normalizeUrl, parseOtp, totp, withHistory, type Field, type Item } from "@openpassword/core";
import type { ApiKeyFound } from "../shared/apikeys.ts";
import type { CardData, IdentityData } from "../shared/formfields.ts";
import type { FrameRef } from "../shared/frames.ts";
import { displayHost, isLoginLike, itemMatch, matchingLogins, parseUrl, registrableDomain, summarize, websiteFor, type LoginSummary } from "../shared/match.ts";
import { ExtError, type FillData, type PromptInfo, type TabMsg } from "../shared/messages.ts";
import { openPending, openedFor } from "./prompts.ts";
import { S, accountById, accounts, findItem, heldItems, isServerOrigin, lastUsedAll, onLock, onUnlock, onVaultsGone, phase, saveTarget, unlockedAccounts, type Account, type Held, type SaveKind } from "./session.ts";
import { ask } from "./uiframes.ts";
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

/** a page of the web app of any signed-in account's server */
export const isAppOrigin = isServerOrigin;

/** Logins for a page from every unlocked account, best first. */
export function loginsFor(url: string): Held[] {
  const held = new Map(heldItems().map((h) => [h.item, h]));
  return matchingLogins(held.keys(), url, lastUsedAll()).map((i) => held.get(i)!);
}

/** The private preferences are read (usage ranking). */
export const ranking = () => Promise.all(unlockedAccounts().map((a) => a.prefs()));

export async function matchesFor(url: string): Promise<LoginSummary[]> {
  await ranking();
  return loginsFor(url).map(({ acc, item }) => ({ ...summarize(item), accountId: acc.id }));
}

async function currentOtp(item: Item): Promise<string | null> {
  const f = getOtpField(item);
  const p = f ? parseOtp(f.value) : null;
  return p ? (await totp(p)).code : null;
}

export async function fillDataFor({ acc, item }: Held): Promise<FillData> {
  await acc.markUsed(item.id);
  const data = { username: getUsername(item), password: getPassword(item), otp: await currentOtp(item) };
  acc.reportUsage(item.id, "fill", data.password ? "password" : data.username ? "username" : "other");
  return data;
}

/** The person said no in the confirmation window (or closed it). */
export const declined = () => new ExtError(t("Nothing was filled."), "declined");

/**
 * Credentials for a content script: only for items that match the frame's own URL. With "Ask before filling logins"
 * on, the person confirms in OpenPassword's own window first ("Open and fill" was already chosen in the popup).
 */
export async function fillForSender(sender: chrome.runtime.MessageSender, itemId: string, accountId?: string): Promise<FillData> {
  const held = findItem(itemId, accountId);
  if (!held) throw new ExtError(t("That item no longer exists."));
  const { acc, item } = held;
  const url = senderUrl(sender);
  if (!itemMatch(item, url)) throw new ExtError(t("This login isn't saved for this website."), "mismatch");
  if (S.settings.askLogins && sender.tab?.id != null && !(await openedFor(sender.tab.id, itemId, url))) {
    const view = { kind: "login" as const, title: item.title, subtitle: getUsername(item), host: displayHost(sender.tab.url ?? url), origins: [senderOrigin(sender)], why: "setting" as const };
    if (!(await ask(sender.tab.id, view, [acc.id])).ok) throw declined();
    // it may have been locked, changed or deleted while the question was up
    const now = findItem(itemId, acc.id);
    if (!now || !itemMatch(now.item, url)) throw declined();
    return fillDataFor(now);
  }
  return fillDataFor(held);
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

/** Fill from the popup (its own confirmation): only frames whose own URL matches the item's websites. */
export async function fillTab(tabId: number, itemId: string, accountId?: string): Promise<number> {
  const held = findItem(itemId, accountId);
  if (!held) throw new ExtError(t("That item no longer exists."));
  const { item } = held;
  const targets = (await tabFrames(tabId)).filter((f) => itemMatch(item, f.url));
  if (!targets.length) throw new ExtError(t("This login isn't saved for this website. Add the website to the item in OpenPassword to fill it here."), "mismatch");
  const data = await fillDataFor(held);
  let filled = 0;
  for (const f of targets) filled += await filledIn(tabId, f, { type: "bg:fill", data, origin: f.origin, signIn: S.settings.autoSignIn });
  return filled;
}

/** Opens a login's website in a new tab; the content script there asks for the login once it sees the form. */
export async function openAndFill(itemId: string, accountId?: string): Promise<void> {
  const held = findItem(itemId, accountId);
  const item = held?.item;
  const site = item && isLoginLike(item) ? item.websites.find((w) => w.url && w.autofill !== "never") : undefined;
  const url = site ? parseUrl(normalizeUrl(site.url)) : null;
  if (!url || !/^https?:$/.test(url.protocol)) throw new ExtError(t("This login has no website to open."));
  const tab = await chrome.tabs.create({ url: url.href });
  if (tab.id != null) await openPending(tab.id, itemId, held!.acc.id, url.href);
}

/**
 * The website a pasted password is saved for, when it isn't saved for the page it's being pasted into (nor for
 * another host of the same site). Archived items and other categories count too.
 */
export function savedElsewhere(url: string, password: string): string | null {
  const here = parseUrl(url);
  if (phase() !== "unlocked" || !S.settings.pasteWarning || !here || password.length < 4) return null;
  let found: string | null = null;
  for (const { item } of heldItems()) {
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
  apiKey?: ApiKeyFound;
  createdAt: number;
  accountId: string;
}

/** The prompt's account, and its name when there are several to tell apart. */
export const promptAccount = (acc: Account) => ({ accountId: acc.id, ...(accounts.length > 1 ? { accountName: acc.label } : {}) });

/** A login submitted (or an API key shown) while every account was locked: kept as long as a prompt, in memory only, until one is unlocked. */
interface LockedCapture {
  id: string;
  tabId: number;
  origin: string;
  url: string;
  username: string;
  password: string;
  oldPassword?: string;
  apiKey?: ApiKeyFound;
  createdAt: number;
}

const PROMPT_TTL = 3 * 60_000;
/** per tab: at most one prompt of each type, shown one after the other */
const prompts = new Map<number, PendingPrompt[]>();
/** usernames typed on a first step ("enter your email") so the password step can pair with them */
const stepUsernames = new Map<number, { origin: string; username: string; at: number }>();
const lockedCaptures = new Map<number, LockedCapture>();
let restored: Promise<void> | null = null;

export function restorePrompts() {
  restored ??= chrome.storage.session.get(["prompts", "lockedCaptures"]).then((r) => {
    for (const c of (r.lockedCaptures as LockedCapture[] | undefined) ?? []) if (Date.now() - c.createdAt < PROMPT_TTL) lockedCaptures.set(c.tabId, c);
    for (const p of (r.prompts as PendingPrompt[] | undefined) ?? []) {
      if (Date.now() - p.createdAt >= PROMPT_TTL) continue;
      const q = { ...p, type: p.type ?? "login" };
      prompts.set(q.tabId, [...(prompts.get(q.tabId) ?? []).filter((x) => x.type !== q.type), q]);
    }
  });
  return restored;
}

export const PROMPT_ALARM = "prompts";

async function persistPrompts() {
  const all = [...prompts.values()].flat();
  const held = [...lockedCaptures.values()];
  await chrome.storage.session.set({ prompts: all, lockedCaptures: held });
  // what was typed goes when its time is up, also when nobody asks for it again
  const next = Math.min(...[...all, ...held].map((p) => p.createdAt + PROMPT_TTL));
  if (Number.isFinite(next)) await chrome.alarms.create(PROMPT_ALARM, { when: next });
  else await chrome.alarms.clear(PROMPT_ALARM);
}

/** (alarm) Forgets prompts whose time is up. */
export async function expirePrompts() {
  await restorePrompts();
  for (const tabId of [...prompts.keys()]) {
    const left = livePrompts(tabId);
    if (left.length) prompts.set(tabId, left);
    else prompts.delete(tabId);
  }
  for (const [tabId, c] of lockedCaptures) if (Date.now() - c.createdAt >= PROMPT_TTL) lockedCaptures.delete(tabId);
  await persistPrompts();
}

const livePrompts = (tabId: number) => (prompts.get(tabId) ?? []).filter((p) => Date.now() - p.createdAt < PROMPT_TTL);
export const livePrompt = (tabId: number, type: SaveKind) => promptOf(tabId, type);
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

onLock(async (acc, last) => {
  if (last) stepUsernames.clear();
  await restorePrompts();
  for (const [tabId, list] of prompts) {
    const keep = last ? [] : list.filter((p) => p.accountId !== acc.id);
    if (keep.length) prompts.set(tabId, keep);
    else prompts.delete(tabId);
  }
  await persistPrompts();
});

// vaults hidden by Travel Mode (or no longer shared): prompts about their items go (they name the item)
onVaultsGone(async (acc) => {
  await restorePrompts();
  let changed = false;
  for (const [tabId, list] of prompts) {
    const keep = list.filter((p) => p.accountId !== acc.id || !p.itemId || !!acc.items[p.itemId]);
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
  const typed = lockedCaptures.delete(tabId);
  if (prompts.delete(tabId) || typed) void persistPrompts();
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
  offline: !!accountById(p.accountId)?.offline,
  accountId: p.accountId,
  accountName: p.accountName,
});

const publicCapture = (c: LockedCapture): PromptInfo => ({ id: c.id, type: c.apiKey ? "apiKey" : "login", kind: "save", host: displayHost(c.url), username: c.username, itemTitle: null, offline: false, locked: true });

export async function captured(
  sender: chrome.runtime.MessageSender,
  c: { username: string; password: string; oldPassword?: string; usernameOnly?: boolean },
): Promise<PromptInfo | null> {
  await restorePrompts();
  const tabId = sender.tab?.id;
  const url = senderUrl(sender);
  const origin = senderOrigin(sender);
  if (tabId == null || !/^https?:/.test(url) || isAppOrigin(origin)) return null;
  if (!S.settings.offerToSave || phase() === "setup") return null;
  let username = c.username.trim();
  if (c.usernameOnly || !c.password) {
    if (username) stepUsernames.set(tabId, { origin, username, at: Date.now() });
    return null;
  }
  const step = stepUsernames.get(tabId);
  if (!username && step && step.origin === origin && Date.now() - step.at < 10 * 60_000) username = step.username;
  const typed = { tabId, origin, url, username, password: c.password, oldPassword: c.oldPassword };

  if (phase() === "locked") {
    // nothing can be looked up now: whether it's new, changed or never to be saved is decided after unlocking
    const prev = lockedCaptures.get(tabId);
    const same = prev && prev.username === username && prev.password === c.password && prev.origin === origin;
    const held: LockedCapture = same ? { ...prev, createdAt: Date.now() } : { ...typed, id: newId(), createdAt: Date.now() };
    lockedCaptures.set(tabId, held);
    await persistPrompts();
    if (sender.frameId) showInTop(tabId, publicCapture(held));
    return publicCapture(held);
  }
  const p = await loginPrompt(typed);
  if (!p) return null;
  const prev = promptOf(tabId, "login");
  if (prev && prev.kind === p.kind && prev.username === p.username && prev.password === p.password && prev.origin === origin) return publicPrompt(livePrompts(tabId)[0] ?? prev);
  return queuePrompt(p, sender.frameId);
}

/** An API key shown while locked: asked about after unlocking. A login typed in the same tab goes first. */
export async function queueLocked(c: Omit<LockedCapture, "id" | "createdAt">): Promise<PromptInfo | null> {
  await restorePrompts();
  const prev = lockedCaptures.get(c.tabId);
  if (prev && Date.now() - prev.createdAt < PROMPT_TTL && (!prev.apiKey || prev.apiKey.key === c.apiKey?.key)) return null;
  const held: LockedCapture = { ...c, id: newId(), createdAt: Date.now() };
  lockedCaptures.set(c.tabId, held);
  await persistPrompts();
  return publicCapture(held);
}

/** what becomes of something other than a login after unlocking (apikeys.ts) */
let lockedOther: (c: LockedCapture) => Promise<PendingPrompt | null> | null = () => null;
export const onLockedCapture = (fn: typeof lockedOther) => (lockedOther = fn);

/** What to offer for a submitted login: a new one, a changed password, or nothing. */
async function loginPrompt({ tabId, origin, url, username, password, oldPassword }: Omit<LockedCapture, "id" | "createdAt">): Promise<PendingPrompt | null> {
  const host = displayHost(url);
  const logins = loginsFor(url);
  const sameUser = logins.filter(({ item }) => getUsername(item).toLowerCase() === username.toLowerCase());
  const editable = ({ acc, item }: Held) => acc.canEdit(item);
  let target: Held | null = null;
  // change-password form: update the login whose password was the old one (if I may edit it)
  if (oldPassword) target = (sameUser.length ? sameUser : logins).find((h) => getPassword(h.item) === oldPassword && editable(h)) ?? null;
  if (!target && sameUser.length) {
    if (sameUser.some((h) => getPassword(h.item) === password)) return null; // already saved
    // logins in vaults without Edit items aren't offered for updating (saving a new one still is)
    target = sameUser.find(editable) ?? null;
  }
  if (!target && !username && logins.some((h) => getPassword(h.item) === password)) return null;
  if (target && getPassword(target.item) === password) return null;
  // no vault I can create items in (e.g. a guest with a view-only vault): nothing to offer
  const acc = target?.acc ?? saveTarget()?.acc;
  if (!acc || (await acc.neverSaveHosts()).includes(host)) return null;
  return {
    id: newId(),
    type: "login",
    kind: target ? "update" : "save",
    host,
    username: username || (target ? getUsername(target.item) : ""),
    itemTitle: target?.item.title ?? null,
    tabId,
    origin,
    url,
    password,
    itemId: target?.item.id ?? null,
    createdAt: Date.now(),
    ...promptAccount(acc),
  };
}

const showInTop = (tabId: number, prompt: PromptInfo) => void chrome.tabs.sendMessage(tabId, { type: "bg:showPrompt", prompt } satisfies TabMsg, { frameId: 0 }).catch(() => {});

/** Unlocked: what was typed while locked gets its real prompt, or goes when there's nothing to save. */
onUnlock(async () => {
  await restorePrompts();
  if (!lockedCaptures.size) return;
  const all = [...lockedCaptures.values()];
  lockedCaptures.clear();
  await persistPrompts();
  for (const c of all) {
    const p = Date.now() - c.createdAt >= PROMPT_TTL ? null : c.apiKey ? await lockedOther(c)?.catch(() => null) : S.settings.offerToSave ? await loginPrompt(c).catch(() => null) : null;
    const tab = await chrome.tabs.get(c.tabId).catch(() => null);
    if (!tab || !p) {
      chrome.tabs.sendMessage(c.tabId, { type: "bg:hidePrompt", id: c.id } satisfies TabMsg, { frameId: 0 }).catch(() => {});
      continue;
    }
    const prompt = await queuePrompt(p, undefined);
    if (samePlace(tab.url ?? "", c.url)) showInTop(c.tabId, prompt);
  }
});

/** Is this the page's prompt for something typed while locked (the person chose Unlock)? */
export async function isLockedPrompt(tabId: number | undefined, id: string): Promise<boolean> {
  await restorePrompts();
  return tabId != null && lockedCaptures.get(tabId)?.id === id;
}

/** same scheme and registrable domain (login.example.co.uk → www.example.co.uk is fine, other.co.uk isn't) */
function samePlace(a: string, b: string): boolean {
  const here = parseUrl(a);
  const there = parseUrl(b);
  return !!here && !!there && here.protocol === there.protocol && registrableDomain(here.hostname) === registrableDomain(there.hostname);
}

export async function pendingPrompt(sender: chrome.runtime.MessageSender): Promise<PromptInfo | null> {
  await restorePrompts();
  const tabId = sender.tab?.id;
  if (tabId == null || sender.frameId) return null;
  // only on the same site the credentials were typed into (e.g. after the post-login redirect)
  const here = senderUrl(sender);
  if (phase() === "locked") {
    const c = lockedCaptures.get(tabId);
    return c && Date.now() - c.createdAt < PROMPT_TTL && samePlace(here, c.url) ? publicCapture(c) : null;
  }
  const p = livePrompts(tabId)[0];
  if (!p || phase() !== "unlocked") return null;
  return samePlace(here, p.url) ? publicPrompt(p) : null;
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

/** saves the other kinds of prompt: cards and identities (forms.ts), sign-in methods (social.ts), API keys (apikeys.ts) */
type Saver = (p: PendingPrompt, acc: Account, opts: { account?: string }) => Promise<{ title?: string }>;
const savers: Partial<Record<SaveKind, Saver>> = {};
export const onSavePrompt = (kinds: SaveKind[], fn: Saver) => kinds.forEach((k) => (savers[k] = fn));

/** an API key the person doesn't want saved isn't asked about again */
let dismissedKey: (key: string) => Promise<void> = async () => {};
export const onDismissPrompt = (fn: typeof dismissedKey) => (dismissedKey = fn);

export async function promptAction(
  sender: chrome.runtime.MessageSender,
  id: string,
  action: "save" | "update" | "dismiss" | "never" | "unlock",
  opts: { account?: string } = {},
): Promise<{ title?: string; next?: PromptInfo | null }> {
  await restorePrompts();
  const tabId = sender.tab?.id;
  const lockedOne = tabId != null ? lockedCaptures.get(tabId) : undefined;
  if (tabId != null && lockedOne?.id === id) {
    if (action !== "dismiss") throw new ExtError(t("Unlock OpenPassword first."), "locked");
    if (lockedOne.apiKey) await dismissedKey(lockedOne.apiKey.key);
    lockedCaptures.delete(tabId);
    await persistPrompts();
    return { next: null };
  }
  const p = tabId != null ? livePrompts(tabId).find((x) => x.id === id) : undefined;
  if (!p) throw new ExtError(t("This prompt has expired."));
  const done = async () => {
    prompts.set(p.tabId, livePrompts(p.tabId).filter((x) => x.id !== p.id));
    if (!prompts.get(p.tabId)?.length) prompts.delete(p.tabId);
    await persistPrompts();
    const next = livePrompts(p.tabId)[0];
    return next ? publicPrompt(next) : null;
  };
  if (action === "dismiss") {
    if (p.apiKey) await dismissedKey(p.apiKey.key);
    return { next: await done() };
  }
  const acc = accountById(p.accountId);
  if (!acc?.ring) throw new ExtError(t("Unlock OpenPassword first."), "locked");
  if (action === "never") {
    await acc.addNeverSave(p.host, p.type);
    return { next: await done() };
  }
  if (p.type !== "login") {
    const save = savers[p.type];
    if (!save) throw new ExtError(t("This prompt has expired."));
    const r = await save(p, acc, opts);
    return { ...r, next: await done() };
  }
  if (p.kind === "update" && p.itemId && acc.items[p.itemId]) {
    const saved = await acc.updateItem(p.itemId, (cur) => {
      const next = structuredClone(cur);
      setField(next, "PASSWORD", p.password);
      if (p.username && !getUsername(next)) setField(next, "USERNAME", p.username);
      return withHistory(cur, next, acc.config.userId ?? undefined);
    });
    return { title: saved.title, next: await done() };
  }
  const vault = acc.saveVault();
  if (!vault) throw noSaveVault();
  const item = newItem("LOGIN", vault.id, acc.config.userId ?? undefined);
  item.title = p.host;
  setField(item, "USERNAME", p.username);
  setField(item, "PASSWORD", p.password);
  item.websites = [websiteFor(p.origin)];
  const saved = await acc.createItem(item);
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
  const sameUser = username ? loginsFor(frame.url).filter((h) => getUsername(h.item).toLowerCase() === username.toLowerCase()) : [];
  // already saved as typed (anywhere I can see it), or a login I may edit; otherwise a new login
  const same = sameUser.find((h) => !password || getPassword(h.item) === password) ?? sameUser.find((h) => h.acc.canEdit(h.item));
  if (same) {
    const { acc, item } = same;
    if (!password || getPassword(item) === password) return { title: item.title, itemId: item.id, updated: false };
    const saved = await acc.updateItem(item.id, (cur) => {
      const next = structuredClone(cur);
      setField(next, "PASSWORD", password);
      return withHistory(cur, next, acc.config.userId ?? undefined);
    });
    return { title: saved.title, itemId: saved.id, updated: true };
  }
  const to = saveTarget();
  if (!to) throw noSaveVault();
  const item = newItem("LOGIN", to.vault.id, to.acc.config.userId ?? undefined);
  item.title = displayHost(frame.url);
  setField(item, "USERNAME", username);
  setField(item, "PASSWORD", password);
  item.websites = [websiteFor(new URL(frame.url).origin)];
  const saved = await to.acc.createItem(item);
  return { title: saved.title, itemId: saved.id, updated: false };
}
