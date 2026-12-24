import { BrowserWindow, clipboard, ipcMain, nativeTheme, type IpcMainInvokeEvent } from "electron";
import { app } from "electron";
import { CH } from "../shared/protocol.ts";
import { accessibilityStatus, openAccessibilitySettings } from "./autotype.ts";
import { fromLocalPage } from "./ipc-guard.ts";
import { localPage } from "./local-pages.ts";
import { loginItemSupported } from "./login-item.ts";
import { pageEvents, vaultState } from "./page-bridge.ts";
import { preloadPath } from "./paths.ts";
import { shortcutRegistered } from "./quick-access.ts";
import { patchSettings, settings, settingsEvents } from "./settings.ts";
import { cliUnlockStatus } from "./cli-unlock.ts";
import { addBrowser, addExtensionId, browserUnlockStatus, forgetBrowser, removeBrowserFolder, removeExtensionId } from "./browser-bridge.ts";
import { createAgentConfig, revealAgentConfig, savePublicKey, sshKeys, sshStatus } from "./ssh.ts";
import { addSshInclude, allowSshHost, checkDiskKeys, forgetDiskScan, importDiskKey, openSshHost, sshHostConfigStatus, sshHostList } from "./ssh-hosts.ts";
import { activityEvents, clearSshActivity, sshActivity } from "./ssh-activity.ts";
import { addSnippetApp, openSnippetItem, removeSnippetApp, snippetStatus } from "./snippets.ts";
import { checkForUpdates, updateEvents, updateStatus } from "./updater.ts";
import { t } from "@openpassword/core/i18n/index";

/**
 * Desktop Settings: settings that belong to this computer's app rather than the vault — start-up, Quick Access,
 * the SSH agent and updates. A local page; the server's web app can't open or change it.
 */
let win: BrowserWindow | null = null;
let onChangeServer: (() => void) | null = null;

export const settingsWindow = () => (win && !win.isDestroyed() ? win : null);

/** after a language change */
export function reloadSettingsWindow() {
  const w = settingsWindow();
  if (!w) return;
  w.setTitle(t("Desktop Settings"));
  void w.loadURL(localPage("settings"));
}

export async function prefsView() {
  return {
    settings: settings(),
    platform: process.platform,
    version: app.getVersion(),
    launchAtLoginSupported: loginItemSupported(),
    shortcutRegistered: shortcutRegistered(),
    accessibility: await accessibilityStatus(),
    ssh: sshStatus(),
    sshHosts: sshHostConfigStatus(),
    cli: cliUnlockStatus(),
    browser: browserUnlockStatus(),
    snippets: snippetStatus(),
    update: updateStatus(),
    vault: vaultState().phase,
    homeDir: app.getPath("home"),
  };
}

export function showSettingsWindow() {
  const existing = settingsWindow();
  if (existing) {
    existing.show();
    existing.focus();
    return;
  }
  const w = new BrowserWindow({
    width: 680,
    height: 720,
    minWidth: 560,
    minHeight: 480,
    show: false,
    title: t("Desktop Settings"),
    backgroundColor: nativeTheme.shouldUseDarkColors ? "#101010" : "#ececee",
    webPreferences: { preload: preloadPath("settings"), contextIsolation: true, sandbox: true, nodeIntegration: false, webSecurity: true, navigateOnDragDrop: false, spellcheck: false },
  });
  win = w;
  w.webContents.on("will-navigate", (e) => e.preventDefault());
  w.once("ready-to-show", () => w.show());
  w.on("closed", () => (forgetDiskScan(), win === w && (win = null)));
  void w.loadURL(localPage("settings"));
}

const notify = () => settingsWindow()?.webContents.send(CH.prefsChanged);

export function registerSettingsWindow(changeServer: () => void) {
  onChangeServer = changeServer;
  const handle = (channel: string, fn: (...args: unknown[]) => unknown) =>
    ipcMain.handle(channel, (e: IpcMainInvokeEvent, ...args) => {
      if (!fromLocalPage(e, settingsWindow(), "settings")) throw new Error("Not allowed");
      return fn(...args);
    });
  handle(CH.prefsGet, () => prefsView());
  handle(CH.prefsSet, (patch) => {
    patchSettings(patch);
    return prefsView();
  });
  handle(CH.prefsSshKeys, () => sshKeys());
  handle(CH.prefsSshActivity, () => sshActivity());
  handle(CH.prefsSshActivityClear, () => clearSshActivity());
  handle(CH.prefsSshConfigCreate, () => createAgentConfig());
  handle(CH.prefsSshConfigReveal, () => revealAgentConfig());
  handle(CH.prefsSshPublicKey, (itemId) => savePublicKey(itemId));
  handle(CH.prefsSshHosts, () => sshHostList());
  handle(CH.prefsSshHostOpen, (id) => openSshHost(id));
  handle(CH.prefsSshHostAllow, (id, allow) => allowSshHost(id, allow));
  handle(CH.prefsSshInclude, () => addSshInclude());
  handle(CH.prefsSshDisk, () => checkDiskKeys());
  handle(CH.prefsSshDiskImport, (id) => importDiskKey(id));
  handle(CH.prefsCheckUpdates, () => checkForUpdates(true));
  handle(CH.prefsCopy, (text) => {
    // configuration snippets and public keys only — nothing secret goes through here
    if (typeof text === "string" && text.length < 20_000) void clipboard.writeText(text);
  });
  handle(CH.prefsBrowserAdd, () => addBrowser(settingsWindow()));
  handle(CH.prefsBrowserRemove, (folder) => removeBrowserFolder(folder));
  handle(CH.prefsBrowserAllow, (id) => addExtensionId(id));
  handle(CH.prefsBrowserDisallow, (id) => void removeExtensionId(id));
  handle(CH.prefsBrowserForget, (id) => forgetBrowser(id));
  handle(CH.prefsSnippetAppAdd, () => addSnippetApp(settingsWindow()));
  handle(CH.prefsSnippetAppRemove, (id) => removeSnippetApp(id));
  handle(CH.prefsSnippetOpen, (itemId) => openSnippetItem(itemId));
  handle(CH.prefsOpenAccessibility, () => openAccessibilitySettings());
  handle(CH.prefsChangeServer, () => onChangeServer?.());
  settingsEvents.on("change", notify);
  settingsEvents.on("cli-unlock-status", notify);
  settingsEvents.on("ssh-hosts", notify);
  settingsEvents.on("browser-unlock-status", notify);
  settingsEvents.on("snippets-status", notify);
  updateEvents.on("status", notify);
  activityEvents.on("change", notify);
  pageEvents.on("state", (s: { phase: string }, prev: { phase: string }) => s.phase !== prev.phase && notify());
}
