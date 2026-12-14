import { BrowserWindow, clipboard, ipcMain, nativeImage, nativeTheme, net, type IpcMainInvokeEvent } from "electron";
import jsQR from "jsqr";
import { normalizeServerUrl, type SetupCode } from "@openpassword/core/setup-code";
import { setupCodeFromText } from "../shared/links.ts";
import { CH, type ClipboardSetup, type SetupInfo, type SetupResult } from "../shared/protocol.ts";
import { fromLocalPage } from "./ipc-guard.ts";
import { localPage } from "./local-pages.ts";
import { preloadPath } from "./paths.ts";
import { settings } from "./settings.ts";
import { t } from "@openpassword/core/i18n/index";

/**
 * First run (and "Change Server…"): the person enters their server's address, or pastes / scans a setup code
 * (server + email + Secret Key, never the password). The window is a local page; a setup code read from the
 * clipboard stays in the main process, only its server and email are shown.
 */
let win: BrowserWindow | null = null;
let pendingCode: SetupCode | null = null;
let onDone: ((server: string, code: SetupCode | null) => void) | null = null;
let onCancel: (() => void) | null = null;

export const setupWindow = () => (win && !win.isDestroyed() ? win : null);

/** after a language change */
export function reloadSetupWindow() {
  const w = setupWindow();
  if (!w) return;
  w.setTitle(t("Set up OpenPassword"));
  void w.loadURL(localPage("setup"));
}

export function showSetupWindow(opts: { code?: SetupCode | null; done: (server: string, code: SetupCode | null) => void; cancel: () => void }) {
  pendingCode = opts.code ?? null;
  onDone = opts.done;
  onCancel = opts.cancel;
  const existing = setupWindow();
  if (existing) {
    existing.webContents.reload();
    existing.show();
    existing.focus();
    return existing;
  }
  const w = new BrowserWindow({
    width: 560,
    height: 640,
    resizable: false,
    maximizable: false,
    fullscreenable: false,
    show: false,
    title: t("Set up OpenPassword"),
    backgroundColor: nativeTheme.shouldUseDarkColors ? "#161618" : "#f4f4f6",
    webPreferences: { preload: preloadPath("setup"), contextIsolation: true, sandbox: true, nodeIntegration: false, webSecurity: true, navigateOnDragDrop: false, spellcheck: false },
  });
  win = w;
  w.webContents.on("will-navigate", (e) => e.preventDefault());
  w.once("ready-to-show", () => w.show());
  w.on("closed", () => {
    if (win !== w) return;
    win = null;
    const cancel = onCancel;
    onCancel = onDone = null;
    pendingCode = null;
    cancel?.();
  });
  void w.loadURL(localPage("setup"));
  return w;
}

function finish(server: string, code: SetupCode | null) {
  const done = onDone;
  onDone = onCancel = null;
  pendingCode = null;
  setupWindow()?.destroy();
  win = null;
  done?.(server, code);
}

/** Checks that an OpenPassword server answers at this address (its /api/health endpoint). */
export async function checkServer(origin: string): Promise<string | null> {
  try {
    const res = await net.fetch(`${origin}/api/health`, { signal: AbortSignal.timeout(10_000), cache: "no-store" });
    const body = (await res.json().catch(() => null)) as { status?: string } | null;
    if (res.ok && body?.status === "ok") return null;
    if (body?.status) return t("The server at {server} reported a problem ({status}). Try again later.", { server: origin, status: body.status });
    return t("{server} doesn't look like an OpenPassword server.", { server: origin });
  } catch (e) {
    const msg = e instanceof Error ? e.message : "";
    if (/CERT|SSL|certificate/i.test(msg)) return t("Couldn't connect securely to {server}: its certificate isn't trusted by this computer.", { server: origin });
    return t("Couldn't reach {server}. Check the address and your connection.", { server: origin });
  }
}

/** Reads a setup code from the clipboard: as text, or as a QR code in a copied image or screenshot. */
async function readClipboardCode(): Promise<{ code: SetupCode; source: "text" | "qr" } | null> {
  const text = await clipboard.readText().catch(() => "");
  const fromText = text ? setupCodeFromText(text) : null;
  if (fromText) return { code: fromText, source: "text" };
  for (const item of await clipboard.read().catch(() => [])) {
    const type = item.types.find((t) => /^image\/(png|jpeg|tiff|bmp)$/.test(t));
    if (!type) continue;
    const blob = (await item.getType(type)) as Blob;
    let img = nativeImage.createFromBuffer(Buffer.from(await blob.arrayBuffer()));
    if (img.isEmpty()) continue;
    if (img.getSize().width > 2400) img = img.resize({ width: 2400, quality: "best" });
    const code = decodeQr(img);
    if (code) return { code, source: "qr" };
  }
  return null;
}

/** nativeImage bitmaps are BGRA; jsQR wants RGBA. */
export function decodeQr(img: Electron.NativeImage): SetupCode | null {
  const { width, height } = img.getSize();
  const bgra = img.toBitmap();
  const rgba = new Uint8ClampedArray(bgra.length);
  for (let i = 0; i < bgra.length; i += 4) {
    rgba[i] = bgra[i + 2];
    rgba[i + 1] = bgra[i + 1];
    rgba[i + 2] = bgra[i];
    rgba[i + 3] = 255;
  }
  const qr = jsQR(rgba, width, height, { inversionAttempts: "attemptBoth" });
  return qr?.data ? setupCodeFromText(qr.data) : null;
}

export function registerSetupIpc() {
  const handle = (channel: string, fn: (...args: unknown[]) => unknown) =>
    ipcMain.handle(channel, (e: IpcMainInvokeEvent, ...args) => {
      if (!fromLocalPage(e, setupWindow(), "setup")) throw new Error("Not allowed");
      return fn(...args);
    });

  handle(CH.setupInfo, (): SetupInfo => ({ currentServer: settings().serverUrl, platform: process.platform, pending: pendingCode ? { server: pendingCode.server, email: pendingCode.email } : null }));

  handle(CH.setupUseServer, async (raw): Promise<SetupResult> => {
    const origin = typeof raw === "string" ? normalizeServerUrl(raw) : null;
    if (!origin) return { ok: false, error: t("Enter your server's address, like vault.example.com. It has to use https (http only works for this computer).") };
    const problem = await checkServer(origin);
    if (problem) return { ok: false, error: problem };
    finish(origin, null);
    return { ok: true };
  });

  handle(CH.setupUseCode, async (raw): Promise<SetupResult> => {
    const code = typeof raw === "string" && raw.trim() ? setupCodeFromText(raw) : pendingCode;
    if (!code) return { ok: false, error: t("That isn't a valid setup code. In OpenPassword on a device that's signed in, open Settings → Devices → Show setup code.") };
    const problem = await checkServer(code.server);
    if (problem) return { ok: false, error: problem };
    finish(code.server, code);
    return { ok: true };
  });

  handle(CH.setupReadClipboard, async (): Promise<ClipboardSetup> => {
    const r = await readClipboardCode();
    if (!r) return { ok: false, error: t("The clipboard doesn't contain a setup code. Copy the code (or a screenshot of its QR code) and try again.") };
    pendingCode = r.code;
    return { ok: true, source: r.source, server: r.code.server, email: r.code.email };
  });

  handle(CH.setupCancel, () => setupWindow()?.close());
}
