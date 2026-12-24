import path from "node:path";
import { app, dialog, globalShortcut } from "electron";
import type { SetupCode } from "@openpassword/core/setup-code";
import { DEEP_LINK_SCHEME, findDeepLink, setupCodeFromText, signInUrl } from "../shared/links.ts";
import { registerAppIpc } from "./app-ipc.ts";
import { codeLinkWaiting, handleCodeLink, initCodeLinks, isCodeLink } from "./code-links.ts";
import { initLocale, localeEvents, setPageLocale } from "./i18n.ts";
import { appWindow, createAppWindow, setQuitting, showAppWindow } from "./app-window.ts";
import { lastPlanForTests, openAccessibilitySettings } from "./autotype.ts";
import { clearOnQuit } from "./clipboard.ts";
import { cliUnlockLog, cliUnlockStatus, forgetCliGrants, initCliUnlock, setCliTestKey, shutdownCliUnlock } from "./cli-unlock.ts";
import { addBrowserFolder, browserUnlockLog, browserUnlockStatus, endBrowserSessions, initBrowserUnlock, setBrowserTestKey, shutdownBrowserUnlock } from "./browser-bridge.ts";
import { relayArgument, runBrowserRelay } from "./browser-relay.ts";
import { isTestMode } from "./env.ts";
import { applyLoginItem, launchedAtLogin } from "./login-item.ts";
import { buildAppMenu } from "./menu.ts";
import { registerPageIpc, tellPage, vaultState } from "./page-bridge.ts";
import { initPowerLock, lockVault, setFakeIdleSeconds, type LockReason } from "./power.ts";
import { hideQuickAccess, initQuickAccess, quickAccessWindow, registerQuickAccessIpc, registerShortcut, reloadQuickAccess, showQuickAccess } from "./quick-access.ts";
import { hardenApp } from "./security.ts";
import { loadSettings, saveSettings, settings, settingsEvents } from "./settings.ts";
import { registerSetupIpc, reloadSetupWindow, setupWindow, showSetupWindow } from "./setup-window.ts";
import { initTray } from "./tray.ts";
import { registerLocalScheme, serveLocalPages } from "./local-pages.ts";
import { watchPending } from "./autofill.ts";
import { iconCacheSize, initIcons } from "./icons.ts";
import { primeBiometric } from "./biometric.ts";
import { initSecretStorage } from "./secret-storage.ts";
import { checkSession, initSessionWatch } from "./session-watch.ts";
import { registerSettingsWindow, reloadSettingsWindow, showSettingsWindow } from "./settings-window.ts";
import { initSsh, setSshTestKeys, shutdownSsh, sshStatus } from "./ssh.ts";
import { approvalLog } from "./ssh-agent.ts";
import { sshActivity } from "./ssh-activity.ts";
import { initSshHosts, lastTerminalPlan } from "./ssh-hosts.ts";
import { checkExpiring, initExpiry, shownForTests } from "./expiry.ts";
import { addSnippetApp, initSnippets, snippetHelperForTests, snippetStatus, stopSnippets } from "./snippets.ts";
import { checkForUpdates, initUpdater, updateStatus } from "./updater.ts";
import { setTestFront, stubQuickAccess } from "./quick-access.ts";
import { t } from "@openpassword/core/i18n/index";

// A development checkout keeps its data apart from the installed app; tests point it at a fresh folder.
if (!app.isPackaged) {
  app.setName("OpenPassword Dev");
  app.setPath("userData", process.env.OPENPASSWORD_DESKTOP_USER_DATA || path.join(app.getPath("appData"), "OpenPassword Dev"));
}
app.enableSandbox();
registerLocalScheme();

let ready = false;
let pendingLink: string | null = findDeepLink(process.argv);

const relay = relayArgument();
if (relay) {
  // a browser started us only to reach the running app
  runBrowserRelay(relay);
} else if (!app.requestSingleInstanceLock()) {
  app.quit();
} else {
  app.on("second-instance", (_e, argv) => {
    const link = findDeepLink(argv);
    if (link) void handleDeepLink(link);
    else openApp();
  });
  app.on("open-url", (e, url) => {
    e.preventDefault();
    if (ready) void handleDeepLink(url);
    else pendingLink = url;
  });
  hardenApp(() => settings().serverUrl);
  app.on("will-quit", () => void shutdownSsh());
  app.on("will-quit", () => shutdownCliUnlock());
  app.on("will-quit", () => shutdownBrowserUnlock());
  app.on("will-quit", () => stopSnippets());
  app.on("before-quit", () => {
    setQuitting();
    clearOnQuit();
  });
  app.on("will-quit", () => globalShortcut.unregisterAll());
  // Closing windows keeps the app in the menu bar / tray; only Quit ends it.
  app.on("window-all-closed", () => {});
  app.on("activate", () => ready && openApp());
  void app.whenReady().then(start);
}

function openApp() {
  const origin = settings().serverUrl;
  if (!origin) return void openSetup();
  if (appWindow()) showAppWindow();
  else createAppWindow({ origin, show: true });
}

function useServer(server: string, code: SetupCode | null) {
  if (settings().serverUrl !== server) setPageLocale(null); // the other server's web app says its own
  if (settings().serverUrl !== server) saveSettings({ ...settings(), serverUrl: server });
  createAppWindow({ origin: server, url: code ? signInUrl(code) : undefined, show: true });
}

function openSetup(code: SetupCode | null = null) {
  showSetupWindow({
    code,
    done: useServer,
    // Closing first run without a server leaves nothing to show.
    cancel: () => !settings().serverUrl && app.quit(),
  });
}

async function handleDeepLink(url: string) {
  if (isCodeLink(url)) return handleCodeLink(url, openApp);
  const code = setupCodeFromText(url);
  if (!code) {
    await dialog.showMessageBox({ type: "warning", message: t("This setup link isn't valid."), detail: t("Show the setup code again on a device that's signed in (Settings → Devices) and try again.") });
    return;
  }
  const current = settings().serverUrl;
  if (!current) return void openSetup(code);
  if (current !== code.server) {
    const r = await dialog.showMessageBox({
      type: "question",
      buttons: [t("Switch Server"), t("Cancel")],
      defaultId: 0,
      cancelId: 1,
      message: t("Sign in to {server}?", { server: code.server }),
      detail: t("OpenPassword is set up for {current}. Switching shows your vaults on {server} instead; you can switch back with Change Server….", { current, server: code.server }),
    });
    if (r.response !== 0) return;
  }
  setupWindow()?.destroy();
  useServer(code.server, code);
}

function lockNow(reason: LockReason) {
  // at once, not only when the page has locked
  forgetCliGrants();
  endBrowserSessions();
  stopSnippets();
  if (vaultState().phase === "unlocked") lockVault();
  if (reason !== "idle") hideQuickAccess();
}

function openSettings() {
  openApp();
  if (vaultState().phase === "unlocked") tellPage({ type: "open-settings" });
}

function start() {
  ready = true;
  serveLocalPages();
  loadSettings();
  initLocale();
  initSecretStorage(); // Linux without a keyring keeps the session in memory
  primeBiometric();
  registerPageIpc();
  registerAppIpc();
  registerQuickAccessIpc();
  registerSetupIpc();
  registerSettingsWindow(() => openSetup());
  const appMenu = () => buildAppMenu({ settings: openSettings, desktopSettings: showSettingsWindow, checkForUpdates: () => void checkForUpdates(true), changeServer: () => openSetup(), quickAccess: () => void showQuickAccess(), lock: () => lockNow("menu"), accessibility: openAccessibilitySettings });
  appMenu();
  localeEvents.on("change", () => {
    appMenu();
    reloadQuickAccess();
    reloadSettingsWindow();
    reloadSetupWindow();
  });
  initTray({ open: openApp, quickAccess: () => void showQuickAccess(), lock: () => lockNow("tray"), settings: openSettings, desktopSettings: showSettingsWindow, quit: () => app.quit() });
  initIcons();
  initSessionWatch();
  initSsh();
  initSshHosts();
  initExpiry();
  initCliUnlock();
  initBrowserUnlock();
  initSnippets();
  initCodeLinks();
  initUpdater();
  initPowerLock(lockNow);
  initQuickAccess();
  registerShortcut(settings().quickAccessShortcut);
  watchPending(() => vaultState().phase === "unlocked" && tellPage({ type: "autofill-pending" }));
  settingsEvents.on("change", (next: ReturnType<typeof settings>, prev: ReturnType<typeof settings>) => {
    if (next.quickAccessShortcut !== prev.quickAccessShortcut) registerShortcut(next.quickAccessShortcut);
    if (next.launchAtLogin !== prev.launchAtLogin) applyLoginItem(next.launchAtLogin);
  });
  if (app.isPackaged) app.setAsDefaultProtocolClient(DEEP_LINK_SCHEME);

  const link = pendingLink;
  pendingLink = null;
  const origin = settings().serverUrl;
  if (!origin) {
    openSetup(link && !isCodeLink(link) ? setupCodeFromText(link) : null);
    if (link && isCodeLink(link)) void handleDeepLink(link);
  } else {
    createAppWindow({ origin, show: !(settings().startInTray || launchedAtLogin()) });
    if (link) void handleDeepLink(link);
  }

  if (isTestMode()) {
    setFakeIdleSeconds(Number(process.env.OPENPASSWORD_DESKTOP_TEST_IDLE_SECONDS ?? 0));
    // Playwright drives these through electronApp.evaluate (development builds only, see env.ts).
    (globalThis as Record<string, unknown>).__openPasswordTest = {
      showQuickAccess,
      hideQuickAccess,
      lockNow,
      openSettings,
      handleDeepLink,
      vaultState,
      settings,
      lastAutoTypePlan: () => lastPlanForTests,
      quickAccessVisible: () => !!quickAccessWindow()?.isVisible(),
      setIdleSeconds: setFakeIdleSeconds,
      setSshTestKeys,
      checkSession,
      iconCacheSize,
      sshStatus,
      sshActivity,
      cliUnlockStatus,
      cliUnlockRequests: () => cliUnlockLog,
      setCliTestKey,
      browserUnlockStatus,
      browserUnlockRequests: () => browserUnlockLog,
      addBrowserFolder,
      setBrowserTestKey,
      codeLinkWaiting,
      snippetStatus,
      snippetHelper: snippetHelperForTests,
      addSnippetApp: (file: string) => addSnippetApp(null, file),
      sshApprovals: () => approvalLog.map((a) => ({ client: a.client.name, app: a.client.app, key: a.key.title, purpose: a.purpose })),
      stubQuickAccess,
      setTestFront,
      lastTerminalPlan: () => lastTerminalPlan,
      checkExpiring,
      expiryNotices: () => shownForTests,
      showSettingsWindow,
      checkForUpdates: () => checkForUpdates(false),
      updateStatus,
      appWindowVisible: () => !!appWindow()?.isVisible(),
    };
  }
}
