import { EventEmitter } from "node:events";
import { ipcMain, type BrowserWindow } from "electron";
import { CH, LOCKED_STATE, type DesktopVaultState, type PageRequest } from "../shared/protocol.ts";
import { fromWindowOrigin } from "./ipc-guard.ts";
import { msg, t } from "@openpassword/core/i18n/index";

/**
 * The connection to the vault page in the app window: the state it reports (no secrets) and requests the main
 * process makes of it (Quick Access search, a value to copy or type, lock…), answered over `desktop:response`.
 */
let win: BrowserWindow | null = null;
let origin: string | null = null;
let state: DesktopVaultState = LOCKED_STATE;
let nextId = 1;
const pending = new Map<number, { resolve: (v: unknown) => void; reject: (e: Error) => void; timer: ReturnType<typeof setTimeout> }>();

/** the preload's answer while the page is still loading */
msg("OpenPassword isn't ready yet");

/** "state" (state, previous) whenever the vault page reports a change. */
export const pageEvents = new EventEmitter();

export const vaultState = () => state;

export function attachPage(w: BrowserWindow | null, o: string | null) {
  win = w;
  origin = o;
  setState(LOCKED_STATE);
  for (const [id, p] of pending) {
    clearTimeout(p.timer);
    p.reject(new Error(t("The app window was closed")));
    pending.delete(id);
  }
}

function setState(next: DesktopVaultState) {
  const prev = state;
  state = next;
  pageEvents.emit("state", next, prev);
}

/** The page navigated or reloaded: until it reports again, assume nothing is unlocked. */
export function pageReset() {
  setState(LOCKED_STATE);
}

const PHASES = new Set(["boot", "signedOut", "locked", "unlocked"]);

function sanitizeState(raw: unknown): DesktopVaultState | null {
  if (!raw || typeof raw !== "object") return null;
  const r = raw as Record<string, unknown>;
  if (!PHASES.has(r.phase as string)) return null;
  const str = (v: unknown) => (typeof v === "string" && v.length < 512 ? v : null);
  const num = (v: unknown, max: number) => (typeof v === "number" && Number.isFinite(v) && v >= 0 ? Math.min(v, max) : 0);
  return {
    phase: r.phase as DesktopVaultState["phase"],
    userId: str(r.userId),
    email: str(r.email),
    authMethod: r.authMethod === "password" || r.authMethod === "sso" ? r.authMethod : null,
    autoLockMinutes: num(r.autoLockMinutes, 60 * 24 * 30),
    clipboardClearSeconds: num(r.clipboardClearSeconds, 3600),
    offline: r.offline === true,
    travelMode: r.travelMode === true,
    sshHosts: str(r.sshHosts) ?? undefined,
    snippets: str(r.snippets) ?? undefined,
  };
}

export function registerPageIpc() {
  ipcMain.on(CH.state, (e, raw) => {
    if (!fromWindowOrigin(e, win, origin)) return;
    const s = sanitizeState(raw);
    if (s) setState(s);
  });
  ipcMain.on(CH.response, (e, id: unknown, ok: unknown, value: unknown) => {
    if (!fromWindowOrigin(e, win, origin) || typeof id !== "number") return;
    const p = pending.get(id);
    if (!p) return;
    pending.delete(id);
    clearTimeout(p.timer);
    if (ok === true) p.resolve(value);
    else p.reject(new Error(typeof value === "string" ? t(value) : t("The request failed")));
  });
}

/** Asks the vault page something. Rejects when there's no page, it doesn't answer in time, or it reports an error. */
export function askPage<T>(req: PageRequest, timeoutMs = 8000): Promise<T> {
  if (!win || win.isDestroyed() || win.webContents.isLoading() && state.phase === "boot") return Promise.reject(new Error(t("OpenPassword isn't ready yet")));
  const id = nextId++;
  return new Promise<T>((resolve, reject) => {
    const timer = setTimeout(() => {
      pending.delete(id);
      reject(new Error(t("OpenPassword didn't answer")));
    }, timeoutMs);
    pending.set(id, { resolve: resolve as (v: unknown) => void, reject, timer });
    win!.webContents.send(CH.request, id, req);
  });
}

/** Fire-and-forget notice to the vault page (lock, activity…). */
export function tellPage(req: PageRequest) {
  askPage(req, 5000).catch(() => {});
}
