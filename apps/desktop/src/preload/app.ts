/**
 * Preload for the app window (sandboxed: only `electron`'s renderer modules are available).
 *
 * Exposes `window.openPasswordDesktop` — and only to pages of the configured server's origin, which the main
 * process passes as --opw-origin. The main process checks the sender of every message again, so a page of any
 * other origin can't use these channels even if this check were bypassed.
 *
 * What the bridge can do:
 *  - report the vault's lock state (no secrets) and answer the main process's requests (Quick Access search,
 *    a value the person chose to copy/type/fill, lock),
 *  - turn Touch ID unlock on/off, and get the account key back after a successful Touch ID prompt,
 *  - read/change the desktop settings, check the Accessibility permission, open Quick Access,
 *  - macOS AutoFill: write the encrypted autofill index for the extension and read what it queued (ciphertext).
 *  - open Desktop Settings, and answer which text snippets there are and what a shortcut that was just typed inserts
 *    (only while the person turned them on there).
 * It can't type into other apps on its own, read the clipboard, open files or run anything.
 */
import { contextBridge, ipcRenderer } from "electron";
import { BRIDGE_VERSION, CH, type PageRequest } from "../shared/protocol.ts";

const allowedOrigin = process.argv.find((a) => a.startsWith("--opw-origin="))?.slice("--opw-origin=".length) ?? null;

if (allowedOrigin && window.location.origin === allowedOrigin) {
  let handler: ((req: PageRequest) => unknown) | null = null;

  ipcRenderer.on(CH.request, async (_e, id: number, req: PageRequest) => {
    if (!handler) return ipcRenderer.send(CH.response, id, false, "OpenPassword isn't ready yet") /* translated by page-bridge */;
    try {
      ipcRenderer.send(CH.response, id, true, await handler(req));
    } catch (err) {
      ipcRenderer.send(CH.response, id, false, err instanceof Error ? err.message : String(err));
    }
  });

  // The desktop app speaks the web app's language: report <html lang> whenever the page sets it. A page that never
  // does (an older server) leaves its initial "en" alone, and the desktop app follows the system.
  const reportLang = () => ipcRenderer.send(CH.pageLang, document.documentElement.lang);
  new MutationObserver((changes) => changes.some((c) => c.target === document.documentElement) && reportLang()).observe(document, { subtree: true, attributes: true, attributeFilter: ["lang"] });
  window.addEventListener("DOMContentLoaded", () => document.documentElement.lang && document.documentElement.lang !== "en" && reportLang(), { once: true });

  contextBridge.exposeInMainWorld("openPasswordDesktop", {
    version: BRIDGE_VERSION,
    platform: process.platform,
    /** text snippets are typed, and one-time password links opened, by the macOS app */
    textSnippets: process.platform === "darwin",
    codeLinks: process.platform === "darwin",
    reportState: (state: unknown) => ipcRenderer.send(CH.state, state),
    onRequest: (fn: (req: PageRequest) => unknown) => {
      handler = fn;
      return () => {
        if (handler === fn) handler = null;
      };
    },
    biometrics: {
      status: (userId: string) => ipcRenderer.invoke(CH.bioStatus, userId),
      enable: (userId: string, key: string) => ipcRenderer.invoke(CH.bioEnable, userId, key),
      unlock: (userId: string) => ipcRenderer.invoke(CH.bioUnlock, userId),
      disable: (userId: string) => ipcRenderer.invoke(CH.bioDisable, userId),
    },
    settings: {
      get: () => ipcRenderer.invoke(CH.settingsGet),
      set: (patch: unknown) => ipcRenderer.invoke(CH.settingsSet, patch),
    },
    accessibility: {
      status: () => ipcRenderer.invoke(CH.accessibility),
      openSettings: () => ipcRenderer.invoke(CH.accessibilityOpen),
    },
    openQuickAccess: () => ipcRenderer.send(CH.openQuickAccess),
    /** the app's own Desktop Settings window (SSH agent, updates…), which the page can open but not change */
    openDesktopSettings: () => ipcRenderer.send(CH.openDesktopSettings),
    clipboard: {
      copySecret: (text: string, clearSeconds: number) => ipcRenderer.invoke(CH.copySecret, text, clearSeconds),
    },
    autofill: {
      status: (userId: string) => ipcRenderer.invoke(CH.autofillStatus, userId),
      read: (userId: string) => ipcRenderer.invoke(CH.autofillRead, userId),
      write: (file: unknown) => ipcRenderer.invoke(CH.autofillWrite, file),
      clear: (userId: string) => ipcRenderer.invoke(CH.autofillClear, userId),
      pending: () => ipcRenderer.invoke(CH.autofillPending),
      ack: (ids: string[]) => ipcRenderer.invoke(CH.autofillAck, ids),
      openSettings: () => ipcRenderer.invoke(CH.autofillOpenSettings),
    },
  });
}
