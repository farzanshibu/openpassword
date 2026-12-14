import { BrowserWindow, nativeTheme, screen, shell, type Rectangle } from "electron";
import { decideNavigation, isSameOrigin, isSsoStart } from "../shared/links.ts";
import { localPage } from "./local-pages.ts";
import { assetPath, preloadPath } from "./paths.ts";
import { attachPage, pageReset } from "./page-bridge.ts";
import { readJson, writeJson } from "./store.ts";
import { t } from "@openpassword/core/i18n/index";

/**
 * The app window: the person's own OpenPassword server, loaded like a browser would, so the vault UI and its API
 * always come from the same origin and match the server's version. The preload (src/preload/app.ts) adds the
 * desktop bridge only for that origin.
 */
let win: BrowserWindow | null = null;
let winOrigin: string | null = null;
let quitting = false;

export const appWindow = () => (win && !win.isDestroyed() ? win : null);
export const setQuitting = () => (quitting = true);

const BOUNDS_FILE = "window-state.json";

function savedBounds(): Partial<Rectangle> {
  const b = readJson(BOUNDS_FILE) as Rectangle | null;
  if (!b || ![b.x, b.y, b.width, b.height].every((n) => Number.isFinite(n))) return { width: 1180, height: 760 };
  const visible = screen.getAllDisplays().some((d) => b.x < d.workArea.x + d.workArea.width - 80 && b.x + b.width > d.workArea.x + 80 && b.y >= d.workArea.y - 20 && b.y < d.workArea.y + d.workArea.height - 80);
  return visible ? b : { width: b.width, height: b.height };
}

export interface AppWindowOptions {
  origin: string;
  url?: string;
  show: boolean;
}

export function createAppWindow({ origin, url, show }: AppWindowOptions): BrowserWindow {
  if (win && !win.isDestroyed()) {
    if (winOrigin === origin) {
      if (url) void win.loadURL(url);
      if (show) showAppWindow();
      return win;
    }
    destroyAppWindow();
  }
  const w = new BrowserWindow({
    ...savedBounds(),
    minWidth: 720,
    minHeight: 500,
    show: false,
    title: "OpenPassword",
    icon: process.platform === "linux" ? assetPath("icon.png") : undefined,
    backgroundColor: nativeTheme.shouldUseDarkColors ? "#101010" : "#ececee",
    webPreferences: {
      preload: preloadPath("app"),
      contextIsolation: true,
      sandbox: true,
      nodeIntegration: false,
      nodeIntegrationInSubFrames: false,
      webSecurity: true,
      allowRunningInsecureContent: false,
      navigateOnDragDrop: false,
      safeDialogs: true,
      spellcheck: true,
      // Quick Access asks this page for search results while the window is hidden: don't throttle it.
      backgroundThrottling: false,
      additionalArguments: [`--opw-origin=${origin}`],
    },
  });
  win = w;
  winOrigin = origin;
  attachPage(w, origin);

  const wc = w.webContents;
  wc.on("will-navigate", (e) => {
    if (isSsoStart(e.url, origin)) {
      e.preventDefault();
      openSsoWindow(e.url, origin);
      return;
    }
    const d = decideNavigation(e.url, origin);
    if (d === "allow") return;
    e.preventDefault();
    if (d === "external") void shell.openExternal(e.url);
  });
  wc.on("will-redirect", (e) => {
    if (e.isMainFrame && !isSameOrigin(e.url, origin)) e.preventDefault();
  });
  wc.on("did-start-navigation", (e) => {
    if (e.isMainFrame && !e.isSameDocument) pageReset();
  });
  wc.on("did-fail-load", (_e, code, description, validatedUrl, isMainFrame) => {
    // -3 = aborted (e.g. a navigation replaced by another one)
    if (!isMainFrame || code === -3 || !isSameOrigin(validatedUrl, origin)) return;
    void w.loadURL(localPage("offline", { server: origin, error: description, retry: validatedUrl }));
  });
  wc.on("render-process-gone", () => pageReset());

  let saveTimer: ReturnType<typeof setTimeout> | null = null;
  const saveBounds = () => {
    if (saveTimer) clearTimeout(saveTimer);
    saveTimer = setTimeout(() => !w.isDestroyed() && !w.isMinimized() && !w.isFullScreen() && writeJson(BOUNDS_FILE, w.getNormalBounds()), 500);
  };
  w.on("resize", saveBounds);
  w.on("move", saveBounds);
  w.on("close", (e) => {
    // Closing the window keeps the app running in the menu bar / tray (and keeps Quick Access working).
    if (!quitting) {
      e.preventDefault();
      w.hide();
    }
  });
  w.on("closed", () => {
    if (win === w) {
      win = null;
      winOrigin = null;
      attachPage(null, null);
    }
  });
  if (show) w.once("ready-to-show", () => w.show());
  void w.loadURL(url ?? `${origin}/app`);
  return w;
}

export function showAppWindow() {
  const w = appWindow();
  if (!w) return;
  if (w.isMinimized()) w.restore();
  w.show();
  w.focus();
}

export function destroyAppWindow() {
  const w = appWindow();
  if (!w) return;
  w.removeAllListeners("close");
  w.destroy();
  win = null;
  winOrigin = null;
  attachPage(null, null);
}

/** Loads a URL of the configured server in the app window (e.g. sign-in with a setup code). */
export function loadInAppWindow(url: string) {
  const w = appWindow();
  if (!w || !winOrigin || !isSameOrigin(url, winOrigin)) return;
  void w.loadURL(url);
  showAppWindow();
}

// ── single sign-on ─────────────────────────────────────

let sso: BrowserWindow | null = null;

/**
 * Single sign-on runs in its own window, so the app window never shows another site. The identity provider's
 * pages get no bridge (no preload). When the flow comes back to the server, the window closes and the app window
 * continues there; both share the same session, so the sign-in cookie is already set.
 */
function openSsoWindow(url: string, origin: string) {
  if (sso && !sso.isDestroyed()) sso.close();
  const parent = appWindow() ?? undefined;
  const s = new BrowserWindow({
    parent,
    width: 520,
    height: 720,
    title: t("Sign in with SSO — OpenPassword"),
    show: false,
    webPreferences: { contextIsolation: true, sandbox: true, nodeIntegration: false, webSecurity: true, navigateOnDragDrop: false, safeDialogs: true },
  });
  sso = s;
  const backToApp = (e: Electron.Event, target: string) => {
    if (isSameOrigin(target, origin) && !new URL(target).pathname.startsWith("/api/")) {
      e.preventDefault();
      s.close();
      loadInAppWindow(target);
      return true;
    }
    return false;
  };
  const guard = (e: Electron.Event & { url: string; isMainFrame?: boolean }) => {
    if (e.isMainFrame === false) return;
    if (backToApp(e, e.url)) return;
    // the identity provider may hop between its own https pages
    if (!e.url.startsWith("https://") && !isSameOrigin(e.url, origin)) e.preventDefault();
  };
  s.webContents.on("will-navigate", guard);
  s.webContents.on("will-redirect", guard);
  s.once("ready-to-show", () => s.show());
  s.on("closed", () => sso === s && (sso = null));
  void s.loadURL(url);
}

