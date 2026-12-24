/**
 * Right-click menu: fill a login / card / identity into the field you right-clicked, generate a password
 * there (and offer to save it), hide OpenPassword on the page, open OpenPassword.
 */
import { DEFAULT_GENERATOR, generateForRules, generatePassword, type GeneratorOptions, type PasswordRules } from "@openpassword/core";
import type { TabMsg } from "../shared/messages.ts";
import { rulesForSite } from "../shared/passwordquirks.ts";
import { rememberGenerated } from "./items.ts";
import { hideHost, isMenuHidden, setMenuHidden } from "./menuhide.ts";
import { phase, ready } from "./session.ts";
import { msg, t } from "@openpassword/core/i18n/index";

const ITEMS: chrome.contextMenus.CreateProperties[] = [
  { id: "opw-fill-login", title: msg("Fill login"), contexts: ["editable"] },
  { id: "opw-fill-card", title: msg("Fill credit card"), contexts: ["editable"] },
  { id: "opw-fill-identity", title: msg("Fill identity"), contexts: ["editable"] },
  { id: "opw-generate", title: msg("Generate password"), contexts: ["editable"] },
  { id: "opw-sep", type: "separator", contexts: ["editable"] },
  { id: "opw-hide", title: msg("Hide OpenPassword on this page"), contexts: ["page", "editable"] },
  { id: "opw-open", title: msg("Open OpenPassword"), contexts: ["page", "editable", "selection", "link", "image"] },
];

export async function createMenus() {
  if (!chrome.contextMenus) return;
  await ready; // the language
  await chrome.contextMenus.removeAll();
  for (const it of ITEMS) chrome.contextMenus.create({ ...it, ...(it.title ? { title: t(it.title) } : {}), documentUrlPatterns: ["http://*/*", "https://*/*"] }, () => void chrome.runtime.lastError);
}

/** a password from the generator settings the popup saved, within what the site accepts */
export async function generated(rules: PasswordRules | null = null): Promise<string> {
  const { generator } = (await chrome.storage.local.get("generator")) as { generator?: GeneratorOptions };
  const o = { ...DEFAULT_GENERATOR, ...(generator ?? {}) };
  return (rules && generateForRules(rules, o)) ?? generatePassword(o);
}

export function listenMenus(openPopup: (windowId?: number) => Promise<void>) {
  chrome.contextMenus?.onClicked.addListener(async (info, tab) => {
    await ready;
    const tabId = tab?.id;
    if (tabId == null) return;
    const id = String(info.menuItemId);
    if (id === "opw-open") return openPopup(tab?.windowId);
    if (id === "opw-hide") {
      const host = hideHost(tab?.url);
      if (!host) return;
      const hidden = !(await isMenuHidden(host));
      await setMenuHidden(host, hidden);
      // close any open inline menu now (the frames read the setting again on the next focus)
      chrome.tabs.sendMessage(tabId, { type: "bg:locked" } satisfies TabMsg).catch(() => {});
      return;
    }
    if (phase() !== "unlocked") return openPopup(tab?.windowId);
    const action = id === "opw-fill-login" ? "fill-login" : id === "opw-fill-card" ? "fill-card" : id === "opw-fill-identity" ? "fill-identity" : id === "opw-generate" ? "generate" : null;
    if (!action) return;
    let msg: TabMsg;
    if (action === "generate") {
      const url = info.frameUrl ?? info.pageUrl ?? "";
      const password = await generated(rulesForSite(url));
      await rememberGenerated(password, url);
      msg = { type: "bg:context", action, password };
    } else msg = { type: "bg:context", action };
    // only the frame the person right-clicked in
    chrome.tabs.sendMessage(tabId, msg, { frameId: info.frameId ?? 0 }).catch(() => {});
  });
}
