/**
 * OpenPassword background (Chrome: service worker; Firefox and Safari: non-persistent background page):
 * message API, auto-lock, periodic sync, keyboard commands.
 */
import { vaultPermissions, type ItemUsageField } from "@openpassword/core";
import { ExtError, type Command, type Msg, type MsgType, type Reply, type TabMsg } from "../shared/messages.ts";
import { rulesForSite } from "../shared/passwordquirks.ts";
import { popupItem } from "../shared/vaultrules.ts";
import { PROMPT_ALARM, captured, expirePrompts, isLockedPrompt, fillForSender, fillPasswordInTab, fillTab, isAppOrigin, matchesFor, openAndFill, pendingPrompt, promptAction, savedElsewhere, saveLoginFromTab, senderOrigin, senderUrl } from "./autofill.ts";
import { CLIPBOARD_ALARM, clearClipboard, scheduleClear } from "./clipboard.ts";
import { capturedForm, fillFormInTab, formCounts, formItems, formsInTab } from "./forms.ts";
import { listenBasicAuth } from "./basicauth.ts";
import { desktopConnect, desktopDisconnect, desktopPair, desktopUnlock, resumeDesktop } from "./desktop.ts";
import { iconsFor } from "./icons.ts";
import { generatedUsed, itemHandlers, offerGenerated } from "./items.ts";
import { clearHidden, hiddenCount, hideHost, isMenuHidden, setMenuHidden } from "./menuhide.ts";
import { otpItems, otpSave } from "./otpsetup.ts";
import { forgetTab, handleBar } from "./prompts.ts";
import { createMenus, generated, listenMenus } from "./menus.ts";
import { siteShown, socialAccount, socialEntriesFor, socialIntent, socialSignInTab } from "./social.ts";
import { confirmDone, confirmGet as uiConfirmGet, uiClose, uiGet, uiOpen, uiResult, uiSize, uiUpdate } from "./uiframes.ts";
import { beginCreate, beginGet, cancelRequest, confirmCreate, confirmGet } from "./passkeys.ts";
import { sshKeyChoices, sshPublicKey } from "./sshfill.ts";
import { approveCheck, approveStart, approveStop, denyDevice, pendingDevices, ssoCancel, ssoLinkPoll, ssoLinkSubmit, ssoStart, ssoTabRemoved, ssoTabUpdated } from "./sso.ts";
import {
  S,
  accounts,
  cancelMfa,
  completeMfa,
  currentAccount,
  findItem,
  friendly,
  heldWithTemplates,
  lockAll,
  onUnlock,
  phase,
  publicState,
  ready,
  saveSettings,
  selectAccount,
  signIn,
  startDuo,
  synced,
  unlockedAccounts,
  type Account,
} from "./session.ts";
import { apiKeysFound } from "./apikeys.ts";
import { getLocale, t } from "@openpassword/core/i18n/index";
import { loadMessages } from "../shared/i18n.ts";

const SYNC_ALARM = "sync";
const AUTOLOCK_ALARM = "autolock";
const EXT_ORIGIN = chrome.runtime.getURL("").replace(/\/$/, "");

const fromExtensionPage = (s: chrome.runtime.MessageSender) =>
  s.id === chrome.runtime.id && (s.origin === EXT_ORIGIN || !!s.url?.startsWith(EXT_ORIGIN + "/"));

// ───────────────────────────── message API ─────────────────────────────

/** the account a request names, else the current one */
function the(accountId?: string): Account {
  const acc = currentAccount(accountId);
  if (!acc) throw new ExtError(accountId ? t("That account is no longer signed in.") : t("Sign in first."));
  return acc;
}

/** The vaults of the unlocked accounts; one that two accounts share is listed once, for the account its items come from. */
function popupVaults() {
  const via = new Map(heldWithTemplates().map(({ acc, item }) => [item.vaultId, acc]));
  const seen = new Set<string>();
  return unlockedAccounts().flatMap((acc) =>
    acc.vaults.flatMap((v) => {
      if (seen.has(v.id) || (via.get(v.id) ?? acc) !== acc) return [];
      seen.add(v.id);
      return [{ id: v.id, name: v.name, type: v.type, permissions: vaultPermissions(v), accountId: acc.id, accountName: acc.label, serverUrl: acc.config.serverUrl }];
    }),
  );
}

const USAGE_FIELDS = new Set<ItemUsageField>(["username", "password", "otp", "card", "other"]);

type Handler = (msg: Msg, sender: chrome.runtime.MessageSender) => Promise<unknown> | unknown;

const popupOnly: Partial<Record<MsgType, Handler>> = {
  ...itemHandlers,
  state: (m) => {
    for (const a of accounts) void a.checkLockedSession(); // a locked single sign-on account finds out it was removed
    return publicState((m as Msg<"state">).accountId);
  },
  selectAccount: async (m) => {
    await selectAccount((m as Msg<"selectAccount">).accountId);
    return publicState((m as Msg<"selectAccount">).accountId);
  },
  desktopConnect: () => desktopConnect(),
  desktopDisconnect: async () => {
    await desktopDisconnect();
    return publicState();
  },
  desktopUnlock: (m) => desktopUnlock(the((m as Msg<"desktopUnlock">).accountId)),
  "ui:desktopPair": (m, s) => desktopPair(s, !!(m as Msg<"ui:desktopPair">).start),
  duoStart: async () => {
    await startDuo();
    return {};
  },
  ssoStart: (m) => ssoStart(m as Msg<"ssoStart">),
  ssoLinkPoll: () => ssoLinkPoll(),
  ssoLinkSubmit: (m) => ssoLinkSubmit((m as Msg<"ssoLinkSubmit">).code),
  ssoCancel: () => ssoCancel(),
  pendingDevices: () => pendingDevices(),
  approveStart: (m) => approveStart((m as Msg<"approveStart">).deviceId),
  approveCheck: () => approveCheck(),
  approveStop: () => approveStop(),
  denyDevice: (m) => denyDevice((m as Msg<"denyDevice">).deviceId),
  signIn: (m) => signIn(m as Msg<"signIn">),
  mfa: async (m) => {
    await completeMfa((m as Msg<"mfa">).code);
    return {};
  },
  cancelMfa: () => {
    cancelMfa();
    return {};
  },
  unlock: (m) => the((m as Msg<"unlock">).accountId).unlock((m as Msg<"unlock">).password),
  lock: async (m) => {
    const { accountId } = m as Msg<"lock">;
    await (accountId ? the(accountId).lock() : lockAll());
    return {};
  },
  signOut: async (m) => {
    await the((m as Msg<"signOut">).accountId).signOut();
    return {};
  },
  reconnect: async (m) => {
    const { accountId } = m as Msg<"reconnect">;
    const which = accountId ? [the(accountId)] : unlockedAccounts().filter((a) => a.reconnect);
    await Promise.all(which.map((a) => a.lockToReconnect()));
    return {};
  },
  items: () => ({
    // no history, no passkey private keys, and no concealed values from vaults without View and copy passwords
    items: heldWithTemplates().map(({ acc, item }) => popupItem(item, acc.canViewPasswords(item.vaultId))),
    vaults: popupVaults(),
    serverUrl: publicState().serverUrl,
  }),
  usage: (m) => {
    const { itemId, accountId, action, field } = m as Msg<"usage">;
    const held = findItem(itemId, accountId);
    if (!held || (action !== "open" && action !== "copy" && action !== "reveal")) return {};
    const kind = field && USAGE_FIELDS.has(field) ? field : undefined;
    // revealing or copying a concealed value needs View and copy passwords (the popup doesn't offer it otherwise)
    if (action !== "open" && kind !== "username" && kind !== "other" && !held.acc.canViewPasswords(held.item.vaultId)) return {};
    held.acc.reportUsage(itemId, action, kind);
    return {};
  },
  sync: async (m) => {
    const { accountId } = m as Msg<"sync">;
    await Promise.allSettled((accountId ? [the(accountId)] : accounts).map((a) => a.sync(false)));
    return publicState(accountId);
  },
  fillTab: async (m) => {
    const { tabId, itemId, accountId } = m as Msg<"fillTab">;
    const cat = findItem(itemId, accountId)?.item.category;
    // cards and identities: the focused frame is the person's choice (see shared/frames.ts)
    if (cat === "CREDIT_CARD" || cat === "IDENTITY") return { filled: await fillFormInTab(tabId, itemId, null, { accountId }) };
    return { filled: await fillTab(tabId, itemId, accountId) };
  },
  detectForms: (m) => formsInTab((m as Msg<"detectForms">).tabId),
  icons: async (m) => ({ icons: await iconsFor((m as Msg<"icons">).domains) }),
  // our frame inside pages and the fill confirmation window (uiframes.ts checks the sender is frame.html)
  "ui:get": (m, s) => uiGet(s, (m as Msg<"ui:get">).sid),
  "ui:result": async (m, s) => {
    const { sid, result, visible, verified } = m as Msg<"ui:result">;
    await uiResult(s, sid, result, !!visible, !!verified);
    return {};
  },
  "ui:size": async (m, s) => {
    const { sid, w, h } = m as Msg<"ui:size">;
    await uiSize(s, sid, Number(w) || 0, Number(h) || 0);
    return {};
  },
  "ui:confirmGet": (m, s) => uiConfirmGet(s, (m as Msg<"ui:confirmGet">).cid),
  "ui:confirm": async (m, s) => {
    const { cid, ok, choice } = m as Msg<"ui:confirm">;
    await confirmDone(s, cid, !!ok, typeof choice === "string" ? choice : undefined);
    return {};
  },
  socialFor: async (m) => {
    const t = await chrome.tabs.get((m as Msg<"socialFor">).tabId).catch(() => null);
    return { entries: phase() === "unlocked" && t?.url ? socialEntriesFor(t.url) : [] };
  },
  socialSignIn: async (m) => {
    const { tabId, itemId, fieldId, accountId } = m as Msg<"socialSignIn">;
    return { clicked: await socialSignInTab(tabId, itemId, fieldId, accountId) };
  },
  saveLoginFromTab: (m) => saveLoginFromTab((m as Msg<"saveLoginFromTab">).tabId),
  inlineMenuHidden: async (m) => {
    const t = await chrome.tabs.get((m as Msg<"inlineMenuHidden">).tabId).catch(() => null);
    const host = hideHost(t?.url);
    return { host, hidden: await isMenuHidden(host) };
  },
  setInlineMenuHidden: async (m) => {
    const { tabId, hidden } = m as Msg<"setInlineMenuHidden">;
    const found = await chrome.tabs.get(tabId).catch(() => null);
    const host = hideHost(found?.url);
    if (!host) throw new ExtError(t("OpenPassword's inline menu only appears on websites."));
    await setMenuHidden(host, hidden);
    chrome.tabs.sendMessage(tabId, { type: "bg:locked" } satisfies TabMsg).catch(() => {});
    return { host, hidden };
  },
  hiddenSites: async (m) => {
    if ((m as Msg<"hiddenSites">).clear) await clearHidden();
    return { count: await hiddenCount() };
  },
  openAndFill: async (m) => {
    if (phase() !== "unlocked") throw new ExtError(t("OpenPassword is locked."), "locked");
    await openAndFill((m as Msg<"openAndFill">).itemId, (m as Msg<"openAndFill">).accountId);
    return {};
  },
  fillPassword: async (m) => {
    const { tabId, password } = m as Msg<"fillPassword">;
    return { filled: await fillPasswordInTab(tabId, password) };
  },
  saveSettings: async (m) => {
    const { settings } = m as Msg<"saveSettings">;
    await saveSettings(settings);
    if (settings.language) await createMenus();
    return publicState();
  },
  clipboardCopied: async (m) => {
    await scheduleClear((m as Msg<"clipboardCopied">).hash);
    return {};
  },
};

const fromContent: Partial<Record<MsgType, Handler>> = {
  generate: async (m, s) => {
    const { maxLength, minLength, passwordRules } = m as Msg<"generate">;
    const url = senderUrl(s);
    return offerGenerated(await generated(rulesForSite(url, { maxLength, minLength, passwordRules: String(passwordRules ?? "") })), url);
  },
  "cs:generatedUsed": (m) => generatedUsed(String((m as Msg<"cs:generatedUsed">).id)),
  "cs:state": async (_m, s) => {
    const hidden = await isMenuHidden(hideHost(s.tab?.url));
    const counts = formCounts();
    return {
      phase: phase(),
      locale: getLocale(),
      hidden,
      inlineMenu: S.settings.inlineMenu && !hidden,
      offerToSave: S.settings.offerToSave,
      offerToSaveForms: S.settings.offerToSaveForms,
      offerToSaveApiKeys: S.settings.offerToSaveApiKeys !== false,
      signInBar: S.settings.signInBar !== false,
      barPosition: S.settings.barPosition,
      autoSignIn: S.settings.autoSignIn,
      pasteWarning: S.settings.pasteWarning,
      hideGenerated: S.settings.hideGenerated,
      isAppOrigin: isAppOrigin(senderOrigin(s)),
      cards: S.settings.suggestCards ? counts.cards : 0,
      identities: S.settings.suggestIdentities ? counts.identities : 0,
      usernames: S.settings.suggestUsernames !== false,
      lockedAccounts: accounts.filter((a) => a.phase() === "locked").length,
    };
  },
  "cs:messages": async () => ({ locale: getLocale(), messages: await loadMessages(getLocale()) }),
  "cs:matches": async (_m, s) => {
    const unlocked = phase() === "unlocked";
    return { phase: phase(), items: unlocked ? await matchesFor(senderUrl(s)) : [], social: unlocked && senderUrl(s) ? socialEntriesFor(senderUrl(s)) : [] };
  },
  "cs:fill": (m, s) => {
    if (phase() !== "unlocked") throw new ExtError(t("OpenPassword is locked."), "locked");
    return fillForSender(s, (m as Msg<"cs:fill">).itemId, (m as Msg<"cs:fill">).accountId);
  },
  "cs:pasteCheck": (m, s) => ({ savedFor: savedElsewhere(senderUrl(s), String((m as Msg<"cs:pasteCheck">).password ?? "")) }),
  "cs:otpItems": (_m, s) => otpItems(s),
  "cs:otpSave": (m, s) => otpSave(s, (m as Msg<"cs:otpSave">).itemId, (m as Msg<"cs:otpSave">).value, (m as Msg<"cs:otpSave">).accountId),
  "cs:bar": async (m, s) => {
    if (phase() !== "unlocked") return { itemId: null, dismissed: false, announce: null };
    return handleBar((m as Msg<"cs:bar">) as never, s.tab?.id, senderUrl(s));
  },
  "cs:sshKeys": (_m, s) => {
    if (phase() !== "unlocked") throw new ExtError(t("OpenPassword is locked."), "locked");
    return sshKeyChoices(s);
  },
  "cs:sshPublicKey": (m, s) => {
    if (phase() !== "unlocked") throw new ExtError(t("OpenPassword is locked."), "locked");
    return sshPublicKey(s, (m as Msg<"cs:sshPublicKey">).itemId, (m as Msg<"cs:sshPublicKey">).accountId);
  },
  "cs:captured": async (m, s) => ({ prompt: await captured(s, m as Msg<"cs:captured">) }),
  "cs:apiKeys": async (m, s) => ({ prompt: await apiKeysFound(s, (m as Msg<"cs:apiKeys">).found) }),
  "cs:formItems": async (m) => ({ items: await formItems((m as Msg<"cs:formItems">).kind) }),
  "cs:fillForm": async (m, s) => {
    if (s.tab?.id == null || s.frameId == null) throw new ExtError(t("OpenPassword can't fill this page."));
    // the sending frame is where the person picked the item: it decides which cross-origin frames may get it
    return { filled: await fillFormInTab(s.tab.id, (m as Msg<"cs:fillForm">).itemId, s.frameId, { accountId: (m as Msg<"cs:fillForm">).accountId, confirm: true }) };
  },
  "cs:capturedForm": async (m, s) => {
    const { card, identity } = m as Msg<"cs:capturedForm">;
    return { prompt: await capturedForm(s, { card, identity }) };
  },
  "cs:pendingPrompt": async (m, s) => {
    // a "Sign in with …" flow may have just come back to this site
    if (s.tab?.id != null && s.frameId === 0 && senderUrl(s)) await siteShown(s.tab.id, senderUrl(s), !!(m as Msg<"cs:pendingPrompt">).loginUi);
    return { prompt: await pendingPrompt(s) };
  },
  "cs:promptAction": async (m, s) => {
    const { id, action, account } = m as Msg<"cs:promptAction">;
    // typed while locked: the popup unlocks, and then the page gets the real prompt (autofill.ts)
    if (action === "unlock" && (await isLockedPrompt(s.tab?.id, id))) {
      await openPopup(s.tab?.windowId);
      return {};
    }
    return promptAction(s, id, action, { account });
  },
  "cs:socialIntent": async (m, s) => {
    await socialIntent(s, (m as Msg<"cs:socialIntent">).provider);
    return {};
  },
  "cs:socialAccount": async (m, s) => {
    await socialAccount(s, (m as Msg<"cs:socialAccount">).account);
    return {};
  },
  "cs:socialUsed": async (m, s) => {
    const { itemId, accountId } = m as Msg<"cs:socialUsed">;
    const held = findItem(itemId, accountId);
    if (held && senderUrl(s) && socialEntriesFor(senderUrl(s)).some((e) => e.itemId === itemId)) {
      await held.acc.markUsed(itemId);
      held.acc.reportUsage(itemId, "fill", "other");
    }
    return {};
  },
  "cs:uiOpen": (m, s) => uiOpen(s, (m as Msg<"cs:uiOpen">).spec),
  "cs:uiUpdate": async (m, s) => {
    const { sid, spec } = m as Msg<"cs:uiUpdate">;
    await uiUpdate(s, sid, spec);
    return {};
  },
  "cs:uiClose": async (m, s) => {
    await uiClose(s, (m as Msg<"cs:uiClose">).sid);
    return {};
  },
  "cs:openPopup": async (_m, s) => {
    await openPopup(s.tab?.windowId);
    return {};
  },
  "pk:create": (m, s) => beginCreate(s, (m as Msg<"pk:create">).options),
  "pk:createConfirm": (m, s) => confirmCreate(s, (m as Msg<"pk:createConfirm">).requestId),
  "pk:get": (m, s) => beginGet(s, (m as Msg<"pk:get">).options),
  "pk:getConfirm": (m, s) => {
    const { requestId, credentialId } = m as Msg<"pk:getConfirm">;
    return confirmGet(s, requestId, credentialId);
  },
  "pk:cancel": async (m, s) => {
    await cancelRequest(s, (m as Msg<"pk:cancel">).requestId);
    return {};
  },
};

/** requests that don't read vault items answer without waiting for a resumed session's first sync */
const NO_ITEMS = new Set<MsgType>([
  "state",
  "signIn",
  "mfa",
  "cancelMfa",
  "duoStart",
  "ssoStart",
  "ssoLinkPoll",
  "ssoLinkSubmit",
  "ssoCancel",
  "approveCheck",
  "approveStop",
  "unlock",
  "lock",
  "reconnect",
  "signOut",
  "saveSettings",
  "clipboardCopied",
  "generate",
  "cs:generatedUsed",
  "generatorHistory",
  "siteRules",
  "cs:messages",
  "cs:openPopup",
  "pk:cancel",
  "cs:socialIntent",
  "cs:socialAccount",
  "inlineMenuHidden",
  "setInlineMenuHidden",
  "hiddenSites",
  "cs:uiOpen",
  "cs:uiUpdate",
  "cs:uiClose",
  "ui:get",
  "ui:size",
  "ui:confirmGet",
  "ui:confirm",
  "selectAccount",
  "desktopConnect",
  "desktopDisconnect",
  "desktopUnlock",
  "ui:desktopPair",
]);
/** requests that mean someone is using OpenPassword (for auto-lock where there's no idle API) */
const ACTIVITY = new Set<MsgType>(["state", "items", "fillTab", "fillPassword", "cs:fill", "cs:bar", "cs:otpSave", "cs:fillForm", "cs:promptAction", "pk:createConfirm", "pk:getConfirm", "socialSignIn", "saveLoginFromTab", "cs:socialUsed", "cs:sshPublicKey", "openAndFill", "drafts", "saveItem", "itemAction"]);

async function handle(msg: Msg, sender: chrome.runtime.MessageSender): Promise<unknown> {
  await ready;
  if (!NO_ITEMS.has(msg.type)) await synced();
  if (ACTIVITY.has(msg.type)) void touch();
  const ext = fromExtensionPage(sender);
  const h = (ext ? popupOnly[msg.type] ?? fromContent[msg.type] : sender.tab ? fromContent[msg.type] : undefined) as Handler | undefined;
  if (!h) throw new ExtError(`Unknown request: ${msg.type}`);
  return h(msg, sender);
}

chrome.runtime.onMessage.addListener((msg: Msg & { target?: string }, sender, sendResponse) => {
  if (sender.id !== chrome.runtime.id || !msg?.type || msg.target === "offscreen") return false;
  handle(msg, sender).then(
    (data) => sendResponse({ ok: true, data } satisfies Reply<unknown>),
    (e) => {
      const f = friendly(e);
      sendResponse({ ok: false, error: f.message, code: f.code } satisfies Reply<unknown>);
    },
  );
  return true;
});

/** Content scripts only load into pages opened after install; add them to tabs that are already open. */
async function injectIntoOpenTabs() {
  const tabs = await chrome.tabs.query({ url: ["http://*/*", "https://*/*"] });
  for (const t of tabs) {
    if (!t.id || t.discarded) continue;
    chrome.scripting.executeScript({ target: { tabId: t.id }, files: ["inpage.js"], world: "MAIN" }).catch(() => {});
    chrome.scripting.executeScript({ target: { tabId: t.id, allFrames: true }, files: ["content.js"] }).catch(() => {});
  }
}

async function openPopup(windowId?: number) {
  try {
    await chrome.action.openPopup(windowId ? { windowId } : undefined);
  } catch {
    await chrome.windows.create({ url: chrome.runtime.getURL("popup.html?standalone=1"), type: "popup", width: 400, height: 620, focused: true });
  }
}

// ───────────────────────────── alarms, idle, commands ─────────────────────────────

const SYNC_MINUTES = 5;

async function ensureAlarms() {
  const s = await chrome.alarms.get(SYNC_ALARM);
  if (!s || s.periodInMinutes !== SYNC_MINUTES) await chrome.alarms.create(SYNC_ALARM, { periodInMinutes: SYNC_MINUTES });
  if (!(await chrome.alarms.get(AUTOLOCK_ALARM))) await chrome.alarms.create(AUTOLOCK_ALARM, { periodInMinutes: 1 });
}
void ensureAlarms();
chrome.runtime.onInstalled.addListener(() => {
  void ensureAlarms();
  void injectIntoOpenTabs();
  void createMenus();
});
chrome.runtime.onStartup.addListener(() => {
  void ensureAlarms();
  void createMenus();
});
listenMenus(openPopup);
listenBasicAuth();
void ready.then(resumeDesktop);
// the account the person just unlocked is the one the popup shows
onUnlock((acc) => void selectAccount(acc.id));

// ───────────── activity (auto-lock in browsers without the idle API: Safari) ─────────────

const ACTIVE_KEY = "lastActive";
let lastActive = 0;
async function touch() {
  const now = Date.now();
  if (now - lastActive < 30_000) return;
  lastActive = now;
  await chrome.storage.session.set({ [ACTIVE_KEY]: now }).catch(() => {});
}
async function idleFor(seconds: number): Promise<boolean> {
  if (chrome.idle?.queryState) return (await chrome.idle.queryState(Math.max(15, seconds))) !== "active";
  const { [ACTIVE_KEY]: at } = (await chrome.storage.session.get(ACTIVE_KEY)) as { [ACTIVE_KEY]?: number };
  return Date.now() - Math.max(at ?? 0, lastActive) > seconds * 1000;
}

// single sign-on: the tab came back from the identity provider
chrome.tabs.onUpdated.addListener((tabId, change) => {
  if (change.url) void ready.then(() => ssoTabUpdated(tabId, change.url!));
});
chrome.tabs.onRemoved.addListener((tabId) => void ready.then(() => (ssoTabRemoved(tabId), forgetTab(tabId))));

chrome.alarms.onAlarm.addListener(async (a) => {
  await ready;
  if (a.name === CLIPBOARD_ALARM) return clearClipboard();
  if (a.name === PROMPT_ALARM) return expirePrompts();
  if (a.name === SYNC_ALARM) {
    for (const acc of accounts) if (!acc.ring) void acc.checkLockedSession();
    if (phase() !== "unlocked") return;
    await synced(); // a woken worker restores items from the record cache first
    await Promise.allSettled(unlockedAccounts().map((acc) => acc.sync(false)));
  }
  if (a.name === AUTOLOCK_ALARM) {
    // offline: try to reconnect every minute (a delta sync with a session; otherwise see whether the server answers)
    for (const acc of unlockedAccounts()) if (acc.offline) void acc.retryOffline();
    // belt and braces next to onStateChanged (a sleeping worker can miss it)
    await lockIdle();
  }
});

/** Locks the accounts whose own time is up; the others stay unlocked. */
async function lockIdle() {
  for (const acc of unlockedAccounts()) {
    const m = acc.autoLockMinutes();
    if (m && (await idleFor(m * 60))) await acc.lock();
  }
}

chrome.idle?.onStateChanged.addListener(async (state) => {
  await ready;
  if (state === "active") return;
  // the screen was locked: every account that locks by itself; idle: the ones that waited long enough
  if (state === "locked") await Promise.all(unlockedAccounts().filter((a) => a.autoLockMinutes() > 0).map((a) => a.lock()));
  else await lockIdle();
});

/** pages stop showing what they had open */
async function lockNow() {
  await lockAll();
  for (const tab of await chrome.tabs.query({ url: ["http://*/*", "https://*/*"] })) if (tab.id) chrome.tabs.sendMessage(tab.id, { type: "bg:locked" } satisfies TabMsg).catch(() => {});
}

const COMMANDS = new Set<string>(["fill-login", "fill-card", "fill-identity"]);
chrome.commands?.onCommand.addListener(async (command, tab) => {
  if (command === "lock") {
    await ready;
    if (phase() === "unlocked") await lockNow();
    return;
  }
  if (!COMMANDS.has(command)) return;
  const t = tab?.id ? tab : (await chrome.tabs.query({ active: true, lastFocusedWindow: true }))[0];
  if (!t?.id) return;
  void touch();
  // every frame gets it; only the focused one acts
  chrome.tabs.sendMessage(t.id, { type: "bg:command", command: command as Command } satisfies TabMsg).catch(() => {});
});
