import { EventEmitter } from "node:events";
import { app, dialog } from "electron";
import { autoUpdater, type UpdateInfo } from "electron-updater";
import { isTestMode } from "./env.ts";
import { settings, settingsEvents } from "./settings.ts";
import { msg, t } from "@openpassword/core/i18n/index";
import { localeEvents } from "./i18n.ts";

/**
 * Updates from a self-hosted feed (electron-updater "generic" provider): the folder where you publish what
 * electron-builder made — latest-mac.yml + the .zip (macOS), latest.yml + the .exe (Windows), latest-linux.yml +
 * the .AppImage (Linux). Off by default; turned on in Desktop Settings, which only the app's own window can change.
 *
 * What protects an update: macOS installs only an update signed by the same Developer ID as the running app
 * (Squirrel.Mac checks the code signature); on Windows, electron-updater checks the installer's Authenticode
 * publisher when the app is signed; the feed's sha512 checks integrity. Unsigned builds have no such protection —
 * use https and a feed you control. See README → "Updates".
 */

export type UpdateStatus =
  | { state: "disabled"; reason: string }
  | { state: "idle" | "checking" | "not-available" }
  | { state: "available" | "downloaded"; version: string }
  | { state: "downloading"; version: string; percent: number }
  | { state: "error"; message: string };

let status: UpdateStatus = { state: "disabled", reason: msg("Updates are off.") };
let timer: ReturnType<typeof setInterval> | null = null;
let configuredFor: string | null = null;
let interactive = false;
export const updateEvents = new EventEmitter();

export const updateStatus = () => status;

function setStatus(s: UpdateStatus) {
  status = s;
  updateEvents.emit("status", s);
}

function supported(): string | null {
  if (!app.isPackaged && !isTestMode()) return t("Updates are only checked in the installed app.");
  if (process.platform === "linux" && !process.env.APPIMAGE && !isTestMode()) return t("On Linux, only the AppImage updates itself; update the .deb with your package manager.");
  return null;
}

function configure(): boolean {
  const s = settings();
  const reason = supported();
  if (!s.autoUpdate || !s.updateFeedUrl || reason) {
    configuredFor = null;
    setStatus({ state: "disabled", reason: reason ?? (s.updateFeedUrl ? t("Automatic updates are off.") : t("No update address set.")) });
    return false;
  }
  if (configuredFor !== s.updateFeedUrl) {
    autoUpdater.setFeedURL({ provider: "generic", url: s.updateFeedUrl });
    configuredFor = s.updateFeedUrl;
  }
  if (status.state === "disabled") setStatus({ state: "idle" });
  return true;
}

let wired = false;
function wire() {
  if (wired) return;
  wired = true;
  autoUpdater.autoDownload = false;
  autoUpdater.autoInstallOnAppQuit = true;
  autoUpdater.allowDowngrade = false;
  autoUpdater.logger = null;
  // development/test builds: electron-updater normally refuses to run outside a packaged app
  if (!app.isPackaged && isTestMode()) autoUpdater.forceDevUpdateConfig = true;
  autoUpdater.on("checking-for-update", () => setStatus({ state: "checking" }));
  autoUpdater.on("update-not-available", () => setStatus({ state: "not-available" }));
  autoUpdater.on("update-available", (info: UpdateInfo) => {
    setStatus({ state: "available", version: info.version });
    void offerDownload(info);
  });
  autoUpdater.on("download-progress", (p) => status.state !== "disabled" && setStatus({ state: "downloading", version: (status as { version?: string }).version ?? "", percent: Math.round(p.percent) }));
  autoUpdater.on("update-downloaded", (info: UpdateInfo) => {
    setStatus({ state: "downloaded", version: info.version });
    void offerRestart(info);
  });
  autoUpdater.on("error", (e: Error) => setStatus({ state: "error", message: friendlyError(e) }));
}

function friendlyError(e: Error): string {
  const m = e.message || String(e);
  if (/ERR_NAME_NOT_RESOLVED|ENOTFOUND|ECONNREFUSED|ERR_CONNECTION/i.test(m)) return t("Couldn't reach the update address.");
  if (/404/.test(m)) return t("No update information at the update address (latest-*.yml missing).");
  if (/signature|code ?sign/i.test(m)) return t("The update isn't signed by the same developer as this app, so it wasn't installed.");
  return m.split("\n")[0].slice(0, 300);
}

async function offerDownload(info: UpdateInfo) {
  if (isTestMode()) return; // tests check the status only
  const r = await dialog.showMessageBox({ type: "info", message: t("OpenPassword {version} is available", { version: info.version }), detail: t("You have {version}. Download it now? It's installed when you restart OpenPassword.", { version: app.getVersion() }), buttons: [t("Download"), t("Later")], defaultId: 0, cancelId: 1 });
  if (r.response === 0) void autoUpdater.downloadUpdate().catch((e: Error) => setStatus({ state: "error", message: friendlyError(e) }));
}

async function offerRestart(info: UpdateInfo) {
  if (isTestMode()) return;
  const r = await dialog.showMessageBox({ type: "info", message: t("OpenPassword {version} is ready", { version: info.version }), detail: t("Restart OpenPassword to finish updating."), buttons: [t("Restart Now"), t("Later")], defaultId: 0, cancelId: 1 });
  if (r.response === 0) autoUpdater.quitAndInstall();
}

/** Checks the feed now (menu "Check for Updates…", Desktop Settings). */
export async function checkForUpdates(fromUser = false): Promise<UpdateStatus> {
  wire();
  interactive = fromUser;
  if (!configure()) {
    if (fromUser && !isTestMode()) await dialog.showMessageBox({ type: "info", message: t("Updates are off"), detail: t((status as { reason?: string }).reason ?? "") });
    return status;
  }
  try {
    await autoUpdater.checkForUpdates();
  } catch (e) {
    setStatus({ state: "error", message: friendlyError(e as Error) });
  }
  if (interactive && !isTestMode() && status.state === "not-available") await dialog.showMessageBox({ type: "info", message: t("OpenPassword is up to date"), detail: t("Version {version}", { version: app.getVersion() }) });
  return status;
}

export function initUpdater() {
  wire();
  const schedule = () => {
    if (timer) clearInterval(timer);
    timer = null;
    if (!configure()) return;
    setTimeout(() => void checkForUpdates(false), 30_000).unref();
    timer = setInterval(() => void checkForUpdates(false), 6 * 60 * 60 * 1000);
    timer.unref();
  };
  schedule();
  // the stored reason is in the old language
  localeEvents.on("change", () => status.state === "disabled" && void configure());
  settingsEvents.on("change", (next: { autoUpdate: boolean; updateFeedUrl: string | null }, prev: { autoUpdate: boolean; updateFeedUrl: string | null }) => {
    if (next.autoUpdate !== prev.autoUpdate || next.updateFeedUrl !== prev.updateFeedUrl) schedule();
  });
}
