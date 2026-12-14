/**
 * Desktop-only settings, kept by the main process in <userData>/desktop-settings.json. Nothing secret lives here:
 * the vault's own preferences (auto-lock, clipboard clearing…) stay in the web app and are reported to the main
 * process while the app runs.
 */
import { normalizeServerUrl } from "@openpassword/core/setup-code";
import { t } from "@openpassword/core/i18n/index";

export interface DesktopSettings {
  /** origin of the person's own OpenPassword server, e.g. https://vault.example.com (null until first run is done) */
  serverUrl: string | null;
  /** Electron accelerator for Quick Access */
  quickAccessShortcut: string;
  launchAtLogin: boolean;
  /** start without showing the main window (the app stays in the menu bar / system tray) */
  startInTray: boolean;
  /** Quick Access → Fill presses Return after the password */
  fillPressEnter: boolean;
  /** serve SSH Key items through the OpenPassword SSH agent */
  sshAgent: boolean;
  /** "app": an approval is remembered for that app until OpenPassword locks; "always": ask for every signature */
  sshApproval: "app" | "always";
  /** `opw signin` may be approved in the app instead of typing the password (see README → "Unlocking opw") */
  cliUnlock: boolean;
  /** check the update feed automatically */
  autoUpdate: boolean;
  /** generic (self-hosted) electron-updater feed, e.g. https://downloads.example.com/openpassword/ */
  updateFeedUrl: string | null;
}

export const DEFAULT_SHORTCUT = "CommandOrControl+Shift+Space";

export const DEFAULT_SETTINGS: DesktopSettings = {
  serverUrl: null,
  quickAccessShortcut: DEFAULT_SHORTCUT,
  launchAtLogin: false,
  startInTray: false,
  fillPressEnter: false,
  sshAgent: false,
  sshApproval: "app",
  cliUnlock: false,
  autoUpdate: false,
  updateFeedUrl: null,
};

/** Update feeds: https, or http on this computer (testing a local feed). */
export function normalizeFeedUrl(input: unknown): string | null {
  if (typeof input !== "string" || !input.trim() || input.length > 2048) return null;
  let u: URL;
  try {
    u = new URL(input.trim());
  } catch {
    return null;
  }
  const local = u.hostname === "localhost" || u.hostname === "127.0.0.1" || u.hostname === "[::1]";
  if (u.protocol !== "https:" && !(u.protocol === "http:" && local)) return null;
  if (u.username || u.password || u.search || u.hash) return null;
  return u.href.endsWith("/") ? u.href : `${u.href}/`;
}

const MODIFIERS = new Set(["command", "cmd", "control", "ctrl", "commandorcontrol", "cmdorctrl", "alt", "option", "altgr", "shift", "super", "meta"]);
const NAMED_KEYS = new Set([
  "space", "tab", "backspace", "delete", "insert", "return", "enter", "up", "down", "left", "right", "home", "end", "pageup", "pagedown", "escape", "esc",
  "plus", "numadd", "numsub", "nummult", "numdiv", "numdec",
  ...Array.from({ length: 24 }, (_, i) => `f${i + 1}`),
  ...Array.from({ length: 10 }, (_, i) => `num${i}`),
]);

/**
 * A global shortcut must be an Electron accelerator with at least one "real" modifier (not just Shift), so it
 * can't swallow ordinary typing in other apps.
 */
export function isValidAccelerator(s: unknown): s is string {
  if (typeof s !== "string" || s.length > 64) return false;
  const parts = s.split("+");
  if (parts.length < 2 || parts.some((p) => !p)) return false;
  const key = parts[parts.length - 1].toLowerCase();
  const mods = parts.slice(0, -1).map((p) => p.toLowerCase());
  if (!mods.every((m) => MODIFIERS.has(m)) || new Set(mods).size !== mods.length) return false;
  if (!mods.some((m) => m !== "shift")) return false;
  return /^[a-z0-9]$/.test(key) || /^[`\-=[\];',./\\]$/.test(key) || NAMED_KEYS.has(key);
}

export function sanitizeSettings(raw: unknown): DesktopSettings {
  const r = (raw && typeof raw === "object" ? raw : {}) as Record<string, unknown>;
  const server = typeof r.serverUrl === "string" ? normalizeServerUrl(r.serverUrl) : null;
  return {
    serverUrl: server,
    quickAccessShortcut: isValidAccelerator(r.quickAccessShortcut) ? r.quickAccessShortcut : DEFAULT_SHORTCUT,
    launchAtLogin: r.launchAtLogin === true,
    startInTray: r.startInTray === true,
    fillPressEnter: r.fillPressEnter === true,
    sshAgent: r.sshAgent === true,
    sshApproval: r.sshApproval === "always" ? "always" : "app",
    cliUnlock: r.cliUnlock === true,
    autoUpdate: r.autoUpdate === true,
    updateFeedUrl: normalizeFeedUrl(r.updateFeedUrl),
  };
}

/** What a page may change through the bridge (the server address only changes through first run / the app menu). */
export type SettingsPatch = Partial<Pick<DesktopSettings, "quickAccessShortcut" | "launchAtLogin" | "startInTray" | "fillPressEnter" | "sshAgent" | "sshApproval" | "cliUnlock" | "autoUpdate" | "updateFeedUrl">>;

/**
 * What the vault page (the server's web app) may change. The update feed, the SSH agent and unlocking opw are only
 * changed in the app's own Desktop Settings window: a page served by the server must not be able to redirect updates
 * or turn on key access.
 */
export const PAGE_SETTINGS = ["quickAccessShortcut", "launchAtLogin", "startInTray", "fillPressEnter"] as const;

export function applySettingsPatch(current: DesktopSettings, patch: unknown, allowed?: readonly string[]): DesktopSettings {
  const raw = (patch && typeof patch === "object" ? patch : {}) as Record<string, unknown>;
  const p = allowed ? Object.fromEntries(Object.entries(raw).filter(([k]) => allowed.includes(k))) : raw;
  const next = { ...current };
  if ("quickAccessShortcut" in p) {
    if (!isValidAccelerator(p.quickAccessShortcut)) throw new Error(t("That shortcut can't be used. Include ⌘/Ctrl, ⌥/Alt or another modifier besides Shift."));
    next.quickAccessShortcut = p.quickAccessShortcut;
  }
  if ("sshApproval" in p) {
    if (p.sshApproval !== "app" && p.sshApproval !== "always") throw new Error("Invalid value for sshApproval");
    next.sshApproval = p.sshApproval;
  }
  if ("updateFeedUrl" in p) {
    if (p.updateFeedUrl === null || p.updateFeedUrl === "") next.updateFeedUrl = null;
    else {
      const url = normalizeFeedUrl(p.updateFeedUrl);
      if (!url) throw new Error(t("The update address must be an https:// URL."));
      next.updateFeedUrl = url;
    }
  }
  for (const k of ["launchAtLogin", "startInTray", "fillPressEnter", "sshAgent", "cliUnlock", "autoUpdate"] as const) {
    if (k in p) {
      if (typeof p[k] !== "boolean") throw new Error(`Invalid value for ${k}`);
      next[k] = p[k] as boolean;
    }
  }
  return next;
}
