import { BrowserWindow, globalShortcut, ipcMain, nativeTheme, screen, shell, type IpcMainInvokeEvent } from "electron";
import type { AutoTypeTarget } from "../shared/autotype.ts";
import { isOpenableWebsite } from "../shared/links.ts";
import {
  CH,
  type FillCredentials,
  type NewLogin,
  type QuickAccessActionResult,
  type QuickAccessInfo,
  type QuickAccessItem,
  type QuickAccessSearch,
  type SaveLoginResult,
  type UnlockResult,
} from "../shared/protocol.ts";
import { appWindow, showAppWindow } from "./app-window.ts";
import { accessibilityStatus, autoType, captureFront, frontApp, targetOf, openAccessibilitySettings, type FrontApp } from "./autotype.ts";
import { biometricUnlockKind } from "./biometric.ts";
import { copySecret } from "./clipboard.ts";
import { iconsFor } from "./icons.ts";
import { isTestMode } from "./env.ts";
import { fromLocalPage } from "./ipc-guard.ts";
import { askPage, pageEvents, tellPage, vaultState } from "./page-bridge.ts";
import { localPage } from "./local-pages.ts";
import { preloadPath } from "./paths.ts";
import { settings } from "./settings.ts";
import { t } from "@openpassword/core/i18n/index";

/**
 * Quick Access: a small always-on-top search window over the unlocked vault, opened with a global shortcut.
 * Its page is local (dist/renderer/quick-access.html) and only ever receives search results; values are fetched
 * from the vault page by the main process when the person chooses Copy, Type or Fill, and go straight to the
 * clipboard or the other app.
 */
let qa: BrowserWindow | null = null;
let target: Promise<AutoTypeTarget> = Promise.resolve({});
/** the app Quick Access was opened over (its items come first until something is typed) */
let front: { name?: string; url?: string } = {};
/** Development/test only: stands in for it. */
let testFront: typeof front | null = null;
export const setTestFront = (f: typeof front | null) => void (isTestMode() && (testFront = f));
let registered: string | null = null;
/** while a Touch ID prompt is up, Quick Access loses focus but shouldn't disappear */
let holdOpen = 0;

export const quickAccessWindow = () => (qa && !qa.isDestroyed() ? qa : null);

/** after a language change */
export function reloadQuickAccess() {
  const w = quickAccessWindow();
  if (!w) return;
  w.setTitle(t("Quick Access"));
  void w.loadURL(localPage("quick-access"));
}

function create(): BrowserWindow {
  const w = new BrowserWindow({
    width: 720,
    height: 460,
    show: false,
    frame: false,
    resizable: false,
    minimizable: false,
    maximizable: false,
    fullscreenable: false,
    skipTaskbar: true,
    alwaysOnTop: true,
    title: t("Quick Access"),
    backgroundColor: nativeTheme.shouldUseDarkColors ? "#1c1c1f" : "#ffffff",
    webPreferences: {
      preload: preloadPath("quick-access"),
      contextIsolation: true,
      sandbox: true,
      nodeIntegration: false,
      webSecurity: true,
      navigateOnDragDrop: false,
      spellcheck: false,
    },
  });
  w.setAlwaysOnTop(true, "floating");
  if (process.platform === "darwin") w.setVisibleOnAllWorkspaces(true, { visibleOnFullScreen: true, skipTransformProcessType: true });
  w.webContents.on("will-navigate", (e) => e.preventDefault());
  w.on("blur", () => {
    if (!holdOpen && !isTestMode() && !w.webContents.isDevToolsOpened()) w.hide();
  });
  w.on("closed", () => qa === w && (qa = null));
  void w.loadURL(localPage("quick-access"));
  return w;
}

export function initQuickAccess() {
  qa = create();
  pageEvents.on("state", (s, prev) => {
    if (s.phase !== prev.phase || s.offline !== prev.offline) quickAccessWindow()?.webContents.send(CH.qaStateChanged);
  });
}

/** What's in front is told after the window is up: list again when it's known, if this is still the same visit. */
async function suggestFor(app: Promise<FrontApp>, visit: typeof front, w: BrowserWindow) {
  const add = (more: typeof front) => {
    if (front !== visit) return false;
    front = visit = { ...visit, ...more };
    if (!w.isDestroyed() && w.isVisible()) w.webContents.send(CH.qaStateChanged);
    return true;
  };
  const { name, url } = await app;
  if (!name || !add({ name })) return;
  // the page's address comes even later (macOS may be asking for permission)
  const address = await url;
  if (address) add({ url: address });
}

export async function showQuickAccess() {
  const w = quickAccessWindow() ?? (qa = create());
  if (!w.isVisible()) {
    const over = await captureFront();
    target = targetOf(over);
    front = testFront ?? {};
    if (!testFront) void suggestFor(frontApp(over, settings().quickAccessWebsite), front, w);
  }
  const d = screen.getDisplayNearestPoint(screen.getCursorScreenPoint()).workArea;
  const [width, height] = w.getSize();
  w.setPosition(Math.round(d.x + (d.width - width) / 2), Math.round(d.y + d.height * 0.2));
  w.show();
  w.focus();
  w.webContents.send(CH.qaShown);
}

export function hideQuickAccess() {
  quickAccessWindow()?.hide();
  front = {};
}

export function toggleQuickAccess() {
  const w = quickAccessWindow();
  if (w?.isVisible() && w.isFocused()) hideQuickAccess();
  else void showQuickAccess();
}

/** (Re-)registers the global shortcut. Returns false when another app already owns it. */
export function registerShortcut(accelerator: string): boolean {
  if (registered) globalShortcut.unregister(registered);
  registered = null;
  try {
    if (globalShortcut.register(accelerator, toggleQuickAccess)) registered = accelerator;
  } catch {
    /* invalid accelerator: settings validation should have caught it */
  }
  return registered === accelerator;
}

export const shortcutRegistered = () => registered !== null && registered === settings().quickAccessShortcut;

// ── IPC ────────────────────────────────────────────────

const str = (v: unknown, max = 512) => (typeof v === "string" && v.length <= max ? v : null);
const fail = (e: unknown): QuickAccessActionResult => ({ ok: false, error: e instanceof Error ? e.message : t("Something went wrong") });

const HEX = /^#[0-9a-f]{3,8}$/i;
function sanitizeItems(raw: unknown): QuickAccessItem[] {
  if (!Array.isArray(raw)) return [];
  return raw
    .slice(0, 100)
    .filter((i): i is QuickAccessItem => !!i && typeof i === "object" && typeof (i as QuickAccessItem).id === "string")
    .map((i) => ({
      ...i,
      reason: i.reason === "front" || i.reason === "recent" ? i.reason : undefined,
      signIn: Array.isArray(i.signIn)
        ? i.signIn
            .filter((m) => m && typeof m.provider === "string" && typeof m.name === "string")
            .slice(0, 8)
            .map((m) => ({ provider: m.provider, name: m.name, color: typeof m.color === "string" && HEX.test(m.color) ? m.color : "#6b7280", account: typeof m.account === "string" ? m.account : undefined, iconDomain: typeof m.iconDomain === "string" ? m.iconDomain : null, ref: typeof m.ref === "string" ? m.ref : undefined }))
        : undefined,
    }));
}

/** Test hook (development builds only): canned search results, e.g. items with sign-in methods. */
let stubbed: QuickAccessItem[] | null = null;
export function stubQuickAccess(items: QuickAccessItem[] | null) {
  if (isTestMode()) stubbed = items;
}

async function search(query: unknown): Promise<QuickAccessSearch> {
  if (!settings().serverUrl || !appWindow()) return { state: "unavailable", message: t("Set up OpenPassword first.") };
  const st = vaultState();
  if (st.phase === "locked") return { state: "locked", email: st.email, biometric: biometricUnlockKind(settings().serverUrl, st.userId) };
  if (st.phase === "signedOut") return { state: "unavailable", message: t("Sign in to OpenPassword to use Quick Access.") };
  // the page says so when it's ready (qaStateChanged)
  if (st.phase !== "unlocked") return { state: "loading" };
  if (stubbed) return { state: "unlocked", items: sanitizeItems(stubbed.filter((i) => `${i.title} ${i.subtitle}`.toLowerCase().includes(String(query ?? "").trim().toLowerCase()))), offline: st.offline };
  try {
    const q = (str(query, 200) ?? "").trim();
    const items = await askPage<unknown>({ type: "search", query: q, ...(!q && (front.name || front.url) ? { front } : {}) });
    return { state: "unlocked", items: sanitizeItems(items), offline: st.offline };
  } catch (e) {
    return { state: "unavailable", message: e instanceof Error ? e.message : t("OpenPassword didn't answer") };
  }
}

/** One value for Copy or Type; the vault page checks the permission ("View and copy passwords") and reports usage. */
async function fieldValue(itemId: unknown, fieldId: unknown, use: "copy" | "type") {
  const id = str(itemId, 64);
  const f = str(fieldId, 64);
  if (!id || !f) throw new Error("Invalid request");
  const r = await askPage<{ value: string; sensitive: boolean } | null>({ type: "field", itemId: id, fieldId: f, use });
  if (!r || typeof r.value !== "string" || !r.value) throw new Error(t("That field is empty."));
  return r;
}

async function typeInto(username: string, password: string, pressEnter: boolean): Promise<QuickAccessActionResult> {
  const access = await accessibilityStatus();
  if (access.ready === false && !isTestMode()) return { ok: false, needsPermission: !!access.canOpenSettings, error: access.message };
  hideQuickAccess();
  const r = await autoType({ username, password, pressEnter }, await target);
  if (!r.ok) void showQuickAccess();
  return r;
}

export function registerQuickAccessIpc() {
  const handle = (channel: string, fn: (e: IpcMainInvokeEvent, ...args: unknown[]) => unknown) =>
    ipcMain.handle(channel, (e, ...args) => {
      if (!fromLocalPage(e, quickAccessWindow(), "quick-access")) throw new Error("Not allowed");
      return fn(e, ...args);
    });

  handle(CH.qaInfo, (): QuickAccessInfo => ({ platform: process.platform, shortcut: settings().quickAccessShortcut, fillPressEnter: settings().fillPressEnter }));
  handle(CH.qaSearch, (_e, q) => search(q));
  handle(CH.qaCopy, async (_e, itemId, fieldId): Promise<QuickAccessActionResult> => {
    try {
      const r = await fieldValue(itemId, fieldId, "copy");
      const secs = r.sensitive ? vaultState().clipboardClearSeconds : 0;
      await copySecret(r.value, secs);
      return { ok: true, clearsIn: secs || undefined };
    } catch (e) {
      return fail(e);
    }
  });
  handle(CH.qaType, async (_e, itemId, fieldId): Promise<QuickAccessActionResult> => {
    try {
      const r = await fieldValue(itemId, fieldId, "type");
      return await typeInto(r.value, "", false);
    } catch (e) {
      return fail(e);
    }
  });
  handle(CH.qaFill, async (_e, itemId): Promise<QuickAccessActionResult> => {
    try {
      const id = str(itemId, 64);
      if (!id) throw new Error("Invalid request");
      const c = await askPage<FillCredentials>({ type: "fill", itemId: id });
      if (!c || typeof c.username !== "string" || typeof c.password !== "string") throw new Error(t("Nothing to fill."));
      return await typeInto(c.username, c.password, settings().fillPressEnter);
    } catch (e) {
      return fail(e);
    }
  });
  handle(CH.qaOpenWebsite, async (_e, itemId): Promise<QuickAccessActionResult> => {
    try {
      const id = str(itemId, 64);
      if (!id) throw new Error("Invalid request");
      const url = await askPage<string | null>({ type: "website", itemId: id });
      if (!url || !isOpenableWebsite(url)) throw new Error(t("This item has no website to open."));
      hideQuickAccess();
      await shell.openExternal(url);
      return { ok: true };
    } catch (e) {
      return fail(e);
    }
  });
  handle(CH.qaOpenItem, (_e, itemId) => {
    const id = str(itemId, 64);
    if (!id) return;
    hideQuickAccess();
    tellPage({ type: "open-item", itemId: id });
    showAppWindow();
  });
  handle(CH.qaGenerate, async () => {
    const p = await askPage<string>({ type: "generate" });
    return typeof p === "string" ? p : "";
  });
  handle(CH.qaSaveLogin, async (_e, raw): Promise<SaveLoginResult> => {
    const r = (raw && typeof raw === "object" ? raw : {}) as Record<string, unknown>;
    const login: NewLogin = { title: str(r.title, 300) ?? "", url: str(r.url, 2048) ?? "", username: str(r.username, 1024) ?? "", password: str(r.password, 1024) ?? "" };
    if (!login.title.trim() && !login.url.trim()) return { ok: false, error: t("Give the login a title or website.") };
    try {
      return await askPage<SaveLoginResult>({ type: "save-login", login }, 20_000);
    } catch (e) {
      return fail(e);
    }
  });
  handle(CH.qaUnlockPassword, async (_e, pw): Promise<UnlockResult> => {
    const password = str(pw, 1024);
    if (!password) return { ok: false, error: t("Enter your password.") };
    try {
      return await askPage<UnlockResult>({ type: "unlock-password", password }, 60_000);
    } catch (e) {
      return fail(e);
    }
  });
  handle(CH.qaUnlockBiometric, async (): Promise<UnlockResult> => {
    holdOpen++;
    try {
      return await askPage<UnlockResult>({ type: "unlock-biometric" }, 60_000);
    } catch (e) {
      return fail(e);
    } finally {
      holdOpen--;
      const w = quickAccessWindow();
      if (w?.isVisible()) w.focus();
    }
  });
  handle(CH.qaOpenApp, () => {
    hideQuickAccess();
    showAppWindow();
  });
  handle(CH.qaHide, () => hideQuickAccess());
  handle(CH.qaOpenAccessibility, () => openAccessibilitySettings());
  handle(CH.qaIcons, (_e, hosts) => iconsFor(hosts));
}
