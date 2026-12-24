/**
 * "Sign in with Google / Apple / …": noticing that someone signed in to a site through a provider, offering
 * to remember it ("Save sign-in method?"), and the saved methods for a site (inline menu, popup).
 *
 * A flow starts when the person clicks a provider's sign-in button on a site (the content script reports it),
 * or when the site's tab — or a popup the site opened — loads the provider's sign-in page (providerFromAuthUrl
 * on the tab's URL, which the browser reports). It ends when the site shows a page without login UI again
 * (see shared/social.ts). The account is taken only from the provider's own sign-in page, when the person
 * picks it there (an account chooser entry or the email they type); otherwise the prompt lists the person's
 * provider-account items, or saves the method without an account.
 *
 * Flows live in memory and chrome.storage.session (dropped when the last account locks).
 */
import {
  SOCIAL_PROVIDERS,
  addSignInMethod,
  findProviderAccountItem,
  getUsername,
  hasSignInMethod,
  newId,
  newItem,
  newWebsite,
  providerFromAuthUrl,
  signInMethods,
  socialProvider,
  withHistory,
  type Item,
} from "@openpassword/core";
import { displayHost, itemMatch, parseUrl, registrableDomain } from "../shared/match.ts";
import { ExtError, type PromptInfo, type SocialEntry, type TabMsg } from "../shared/messages.ts";
import { cleanAccount, flowOutcome, sameSite, type SocialFlow } from "../shared/social.ts";
import { isAppOrigin, loginsFor, noSaveVault, onSavePrompt, promptAccount, publicPrompt, queuePrompt, restorePrompts, sendToFrame, tabFrames, type PendingPrompt } from "./autofill.ts";
import { S, findItem, heldItems, onLock, phase, saveTarget } from "./session.ts";
import { t } from "@openpassword/core/i18n/index";

const KEY = "socialFlows";
const flows = new Map<number, SocialFlow>();
/** the last site page each tab showed (a flow can start with the tab leaving it for the provider) */
const lastSite = new Map<number, string>();
let restored: Promise<void> | null = null;

function restore() {
  restored ??= chrome.storage.session
    .get(KEY)
    .then((r) => {
      for (const f of (r[KEY] as SocialFlow[] | undefined) ?? []) if (Date.now() - f.startedAt < 10 * 60_000) flows.set(f.tabId, f);
    })
    .catch(() => {});
  return restored;
}
const persist = () => chrome.storage.session.set({ [KEY]: [...flows.values()] }).catch(() => {});

onLock(async (_acc, last) => {
  if (!last) return;
  await restore();
  flows.clear();
  lastSite.clear();
  await chrome.storage.session.remove(KEY);
});
chrome.tabs.onRemoved.addListener((tabId) => {
  lastSite.delete(tabId);
  if (flows.delete(tabId)) void persist();
  void popupClosed(tabId);
});

const enabled = () => phase() === "unlocked" && S.settings.offerToSave;

/** a page of a site someone could sign in to (not the provider itself, not OpenPassword's own web app) */
function isSitePage(url: string): boolean {
  const u = parseUrl(url);
  if (!u || !/^https?:$/.test(u.protocol) || isAppOrigin(u.origin) || providerFromAuthUrl(url)) return false;
  const host = u.hostname.toLowerCase();
  return !SOCIAL_PROVIDERS.some((p) => p.accountDomains.some((d) => host === d || host.endsWith(`.${d}`)));
}

function newFlow(tabId: number, siteUrl: string, provider: string, viaClick: boolean): SocialFlow {
  return { tabId, siteUrl, startUrl: siteUrl, provider, startedAt: Date.now(), viaClick, authSeen: false };
}

/** an OAuth URL usually names the site it returns to (redirect_uri, origin, continue…) */
function mentionsSite(authUrl: string, siteUrl: string): boolean {
  const site = parseUrl(siteUrl);
  if (!site) return false;
  let text = authUrl;
  for (let i = 0; i < 3; i++) {
    try {
      const d = decodeURIComponent(text);
      if (d === text) break;
      text = d;
    } catch {
      break;
    }
  }
  return text.toLowerCase().includes(registrableDomain(site.hostname));
}

// ───────────────────────────── what the browser reports ─────────────────────────────

/** A provider button was clicked in the site's tab (any frame of it, e.g. the Google Identity Services iframe). */
export async function socialIntent(sender: chrome.runtime.MessageSender, provider: string) {
  await restore();
  const tabId = sender.tab?.id;
  const top = sender.tab?.url ?? "";
  if (tabId == null || !enabled() || !isSitePage(top)) return;
  const p = socialProvider(provider);
  if (!SOCIAL_PROVIDERS.includes(p)) return;
  const prev = flows.get(tabId);
  const f = prev && prev.provider === p.id && sameSite(prev.siteUrl, top) ? { ...prev, viaClick: true } : newFlow(tabId, top, p.id, true);
  flows.set(tabId, f);
  await persist();
}

async function onUrl(tabId: number, url: string, openerTabId?: number) {
  if (!enabled()) return;
  await restore();
  const p = providerFromAuthUrl(url);
  if (!p) {
    if (isSitePage(url)) lastSite.set(tabId, url);
    return;
  }
  // the provider's sign-in page: in the site's own tab, or in a popup the site opened
  let siteTab = tabId;
  let flow = flows.get(tabId);
  if (!flow && openerTabId != null) {
    flow = flows.get(openerTabId);
    siteTab = openerTabId;
    if (!flow) {
      const opener = await chrome.tabs.get(openerTabId).catch(() => null);
      if (opener?.url && isSitePage(opener.url) && mentionsSite(url, opener.url)) flow = newFlow(openerTabId, opener.url, p.id, false);
    }
  }
  if (!flow && !lastSite.has(tabId)) {
    // a new tab / window without a known opener (Firefox doesn't report one for window.open popups): the
    // provider page that opens right after a click on that provider's button belongs to that click
    const recent = [...flows.values()].filter((f) => f.viaClick && !f.authSeen && f.provider === p.id && f.tabId !== tabId && Date.now() - f.startedAt < 30_000);
    if (recent.length === 1) {
      flow = recent[0];
      siteTab = flow.tabId;
    }
  }
  if (!flow) {
    siteTab = tabId;
    const last = lastSite.get(tabId);
    // without a click on a provider button, the sign-in page has to name the site it returns to
    if (last && mentionsSite(url, last)) flow = newFlow(tabId, last, p.id, false);
  }
  if (!flow) return;
  flow.provider = p.id;
  flow.authSeen = true;
  if (siteTab !== tabId) flow.authTabId = tabId;
  flows.set(siteTab, flow);
  await persist();
}

chrome.tabs.onUpdated.addListener((tabId, info, tab) => {
  if (info.url) void onUrl(tabId, info.url, tab.openerTabId);
});
chrome.tabs.onCreated.addListener((tab) => {
  const url = tab.pendingUrl || tab.url;
  if (tab.id != null && url) void onUrl(tab.id, url, tab.openerTabId);
});

/** On the provider's sign-in page: the account the person picked or typed (only from the provider's own pages). */
export async function socialAccount(sender: chrome.runtime.MessageSender, account: string) {
  await restore();
  const tabId = sender.tab?.id;
  const acct = cleanAccount(account);
  const u = parseUrl(sender.url ?? "");
  if (tabId == null || !acct || !u || u.protocol !== "https:" || (sender.origin && sender.origin !== u.origin)) return;
  const host = u.hostname.toLowerCase();
  for (const f of flows.values()) {
    if (f.authTabId !== tabId && f.tabId !== tabId) continue;
    const p = socialProvider(f.provider);
    if (!(providerFromAuthUrl(u.href)?.id === p.id || p.accountDomains.some((d) => host === d || host.endsWith(`.${d}`)))) continue;
    f.account = acct;
    await persist();
  }
}

/** The popup the site opened for the provider closed: is the site signed in now? */
async function popupClosed(tabId: number) {
  const flow = [...flows.values()].find((f) => f.authTabId === tabId);
  if (!flow || !enabled()) return;
  const site = await chrome.tabs.get(flow.tabId).catch(() => null);
  if (!site?.url) return;
  const top = (await tabFrames(flow.tabId).catch(() => [])).find((f) => f.frameId === 0);
  if (!top) return;
  const r = await sendToFrame<{ loginUi: boolean }>(flow.tabId, top, { type: "bg:checkSignedIn", waitMs: 6000 });
  if (!r) return;
  const prompt = await siteShown(flow.tabId, top.url, r.loginUi);
  if (prompt) chrome.tabs.sendMessage(flow.tabId, { type: "bg:showPrompt", prompt } satisfies TabMsg, { frameId: 0 }).catch(() => {});
}

/** The site's top-level page loaded (or changed): offers to save when the flow finished. */
export async function siteShown(tabId: number, pageUrl: string, loginUi: boolean): Promise<PromptInfo | null> {
  await restore();
  const flow = flows.get(tabId);
  if (!flow) return null;
  const outcome = flowOutcome(flow, pageUrl, loginUi);
  if (outcome === "wait") return null;
  flows.delete(tabId);
  await persist();
  if (outcome === "drop" || !enabled()) return null;
  return offer(tabId, flow);
}

// ───────────────────────────── the prompt ─────────────────────────────

/** LOGIN items for a provider's own accounts ("your Google login") */
function providerAccounts(providerId: string): Item[] {
  const p = socialProvider(providerId);
  return heldItems().map((h) => h.item).filter(
    (it) =>
      !it.trashedAt &&
      it.category === "LOGIN" &&
      it.websites.some((w) => {
        const host = displayHost(/^[a-z]+:/i.test(w.url) ? w.url : `https://${w.url}`).toLowerCase();
        return !!host && p.accountDomains.some((d) => host === d || host.endsWith(`.${d}`));
      }),
  );
}

async function offer(tabId: number, flow: SocialFlow): Promise<PromptInfo | null> {
  await restorePrompts();
  const provider = socialProvider(flow.provider);
  const site = parseUrl(flow.siteUrl);
  if (!site) return null;
  const host = displayHost(flow.siteUrl);
  const logins = loginsFor(flow.siteUrl);
  if (logins.some(({ acc, item }) => hasSignInMethod(item, provider.id, flow.account, acc.items))) return null;
  // the site's login I may edit gets the method; otherwise a new login, if some vault lets me create items
  const target = logins.find(({ acc, item }) => acc.canEdit(item)) ?? null;
  const acc = target?.acc ?? saveTarget()?.acc;
  if (!acc || (await acc.neverSaveHosts("social")).includes(host)) return null;
  const accounts = [...new Set([flow.account, ...providerAccounts(provider.id).map(getUsername)].filter((a): a is string => !!a))];
  const p: PendingPrompt = {
    id: newId(),
    type: "social",
    kind: "save",
    tabId,
    origin: site.origin,
    url: flow.siteUrl,
    host,
    username: "",
    password: "",
    itemTitle: target?.item.title ?? null,
    itemId: target?.item.id ?? null,
    ...promptAccount(acc),
    provider: { id: provider.id, name: provider.name },
    account: flow.account,
    accounts,
    createdAt: Date.now(),
  };
  return queuePrompt(p, 0).then(() => publicPrompt(p));
}

onSavePrompt(["social"], async (p, acc, opts) => {
  if (!p.provider) throw new ExtError(t("This prompt has expired."));
  const account = typeof opts.account === "string" ? opts.account.trim().slice(0, 200) || undefined : p.account;
  const items = Object.values(acc.items); // the link to the provider's login works within one account
  const ref = findProviderAccountItem(items, p.provider.id, account)?.id;
  const userId = acc.config.userId ?? undefined;
  if (p.itemId && acc.items[p.itemId] && acc.canEdit(acc.items[p.itemId])) {
    const saved = await acc.updateItem(p.itemId, (cur) => withHistory(cur, addSignInMethod(structuredClone(cur), p.provider!.id, account, ref), userId));
    return { title: saved.title };
  }
  const vault = acc.saveVault();
  if (!vault) throw noSaveVault();
  let item = newItem("LOGIN", vault.id, userId);
  item.title = p.host;
  item.websites = [{ ...newWebsite(p.origin), label: "website" }];
  item = addSignInMethod(item, p.provider.id, account, ref);
  const saved = await acc.createItem(item);
  return { title: saved.title };
});

// ───────────────────────────── saved methods ─────────────────────────────

/** "Sign in with …" methods saved for a page, best match first. */
export function socialEntriesFor(url: string): SocialEntry[] {
  const out: SocialEntry[] = [];
  for (const { acc, item } of loginsFor(url)) {
    for (const m of signInMethods(item, acc.items)) {
      const viaRef = m.ref ? acc.items[m.ref] : undefined;
      out.push({
        itemId: item.id,
        accountId: acc.id,
        fieldId: m.fieldId,
        itemTitle: item.title || displayHost(url),
        provider: m.provider.id,
        providerName: m.provider.name,
        account: m.account ?? (viaRef ? getUsername(viaRef) || undefined : undefined),
      });
    }
  }
  return out;
}

/** The popup's "Sign in": clicks the provider button in the tab's page (or shows a reminder there). */
export async function socialSignInTab(tabId: number, itemId: string, fieldId: string, accountId?: string): Promise<boolean> {
  const held = findItem(itemId, accountId);
  const frames = await tabFrames(tabId);
  const top = frames.find((f) => f.frameId === 0);
  if (!held || !top || !itemMatch(held.item, top.url)) throw new ExtError(t("This sign-in method isn't saved for this website."), "mismatch");
  const { acc, item } = held;
  const m = signInMethods(item, acc.items).find((x) => x.fieldId === fieldId);
  if (!m) throw new ExtError(t("That sign-in method no longer exists."));
  const account = m.account ?? (m.ref ? getUsername(acc.items[m.ref] ?? ({ sections: [] } as unknown as Item)) || undefined : undefined);
  await acc.markUsed(item.id);
  acc.reportUsage(item.id, "fill", "other");
  const r = await sendToFrame<{ clicked: boolean }>(tabId, top, { type: "bg:socialSignIn", provider: m.provider.id, account, origin: top.origin });
  return !!r?.clicked;
}
