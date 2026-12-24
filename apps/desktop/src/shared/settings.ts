/**
 * Desktop-only settings, kept by the main process in <userData>/desktop-settings.json. Nothing secret lives here:
 * the vault's own preferences (auto-lock, clipboard clearing…) stay in the web app and are reported to the main
 * process while the app runs.
 */
import { normalizeServerUrl } from "@openpassword/core/setup-code";
import { t } from "@openpassword/core/i18n/index";
import { parseTerminalCommand } from "./ssh-hosts.ts";
import { readSnippetApps, type SnippetApp } from "./snippets.ts";

/** how long an approval for an app lasts; never past the next lock */
export const SSH_APPROVALS = ["app", "1h", "4h", "8h", "always"] as const;
export type SshApprovalMode = (typeof SSH_APPROVALS)[number];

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
  /** "app": an approval is remembered for that app until OpenPassword locks; "1h"…: that long at most; "always": ask for every signature */
  sshApproval: SshApprovalMode;
  /** an approval covers every app on this computer, not just the one asking (for the same key and time) */
  sshApprovalAllApps: boolean;
  /** write ~/.openpassword/ssh-config with the servers of SSH keys (main/ssh-hosts.ts) */
  sshHostConfig: boolean;
  /** servers in shared vaults the person let into that file (ids of shared/ssh-hosts.ts) */
  sshSharedHosts: string[];
  /** what opens a server: the system's terminal, iTerm (macOS) or the command below */
  sshTerminal: "default" | "iterm" | "custom";
  sshTerminalCommand: string;
  /** tell about items that expire soon: how many, or their titles */
  expiryNotifications: "off" | "count" | "titles";
  /** Quick Access asks the browser in front for its page's address, to suggest logins (macOS) */
  quickAccessWebsite: boolean;
  /** `opw signin` may be approved in the app instead of typing the password (see README → "Unlocking opw") */
  cliUnlock: boolean;
  /** the browser extension may be unlocked with this app (see README → "Unlocking browsers") */
  browserUnlock: boolean;
  /** our extension's ids in Chromium-based browsers: only these may start the native-messaging relay */
  browserExtensionIds: string[];
  /** profile folders of Chromium-based browsers we don't know */
  browserFolders: string[];
  /** macOS: replace the shortcuts of text snippets while typing in any app (main/snippets.ts) */
  snippets: boolean;
  /** also snippets in vaults other people can edit */
  snippetsShared: boolean;
  /** apps where shortcuts are left alone */
  snippetApps: SnippetApp[];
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
  sshApprovalAllApps: false,
  sshHostConfig: false,
  sshSharedHosts: [],
  sshTerminal: "default",
  sshTerminalCommand: "",
  expiryNotifications: "off",
  quickAccessWebsite: false,
  cliUnlock: false,
  browserUnlock: false,
  browserExtensionIds: [],
  browserFolders: [],
  snippets: false,
  snippetsShared: false,
  snippetApps: [],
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

/** Chromium's extension ids */
const isExtensionId = (v: string) => /^[a-p]{32}$/.test(v);
const isFolder = (v: string) => /^(\/|[A-Za-z]:\\)/.test(v) && v.length <= 1024 && !/[\u0000-\u001f]/.test(v);
const isHostId = (v: string) => /^[0-9a-f]{32}$/.test(v);
const strings = (raw: unknown, ok: (v: string) => boolean, max = 20): string[] =>
  Array.isArray(raw) ? [...new Set(raw.filter((v): v is string => typeof v === "string" && ok(v)))].slice(-max) : [];
const TERMINALS = ["default", "iterm", "custom"] as const;
const EXPIRY = ["off", "count", "titles"] as const;
const oneOf = <T extends string>(list: readonly T[], v: unknown): T | undefined => list.find((x) => x === v);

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
    sshApproval: oneOf(SSH_APPROVALS, r.sshApproval) ?? "app",
    sshApprovalAllApps: r.sshApprovalAllApps === true,
    sshHostConfig: r.sshHostConfig === true,
    sshSharedHosts: strings(r.sshSharedHosts, isHostId, 500),
    sshTerminal: oneOf(TERMINALS, r.sshTerminal) ?? "default",
    sshTerminalCommand: typeof r.sshTerminalCommand === "string" ? r.sshTerminalCommand.slice(0, 1000) : "",
    expiryNotifications: oneOf(EXPIRY, r.expiryNotifications) ?? "off",
    quickAccessWebsite: r.quickAccessWebsite === true,
    cliUnlock: r.cliUnlock === true,
    browserUnlock: r.browserUnlock === true,
    browserExtensionIds: strings(r.browserExtensionIds, isExtensionId),
    browserFolders: strings(r.browserFolders, isFolder),
    snippets: r.snippets === true,
    snippetsShared: r.snippetsShared === true,
    snippetApps: readSnippetApps(r.snippetApps),
    autoUpdate: r.autoUpdate === true,
    updateFeedUrl: normalizeFeedUrl(r.updateFeedUrl),
  };
}

/** What a page may change through the bridge (the server address only changes through first run / the app menu). */
export type SettingsPatch = Partial<Pick<DesktopSettings, "quickAccessShortcut" | "launchAtLogin" | "startInTray" | "fillPressEnter" | "sshAgent" | "sshApproval" | "sshApprovalAllApps" | "sshHostConfig" | "sshSharedHosts" | "sshTerminal" | "sshTerminalCommand" | "expiryNotifications" | "quickAccessWebsite" | "cliUnlock" | "browserUnlock" | "browserExtensionIds" | "browserFolders" | "snippets" | "snippetsShared" | "snippetApps" | "autoUpdate" | "updateFeedUrl">>;

/**
 * What the vault page (the server's web app) may change. The update feed, the SSH agent, unlocking opw or browsers and
 * text snippets are only changed in the app's own Desktop Settings window: a page served by the server must not be able
 * to redirect updates, turn on key access or have typing watched.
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
    const v = oneOf(SSH_APPROVALS, p.sshApproval);
    if (!v) throw new Error("Invalid value for sshApproval");
    next.sshApproval = v;
  }
  if ("sshTerminal" in p) {
    const v = oneOf(TERMINALS, p.sshTerminal);
    if (!v) throw new Error("Invalid value for sshTerminal");
    next.sshTerminal = v;
  }
  if ("sshTerminalCommand" in p) {
    const v = String(p.sshTerminalCommand ?? "").trim();
    if (v) parseTerminalCommand(v); // says what's wrong with it
    next.sshTerminalCommand = v;
  }
  if ("expiryNotifications" in p) {
    const v = oneOf(EXPIRY, p.expiryNotifications);
    if (!v) throw new Error("Invalid value for expiryNotifications");
    next.expiryNotifications = v;
  }
  if ("sshSharedHosts" in p) next.sshSharedHosts = strings(p.sshSharedHosts, isHostId, 500);
  if ("updateFeedUrl" in p) {
    if (p.updateFeedUrl === null || p.updateFeedUrl === "") next.updateFeedUrl = null;
    else {
      const url = normalizeFeedUrl(p.updateFeedUrl);
      if (!url) throw new Error(t("The update address must be an https:// URL."));
      next.updateFeedUrl = url;
    }
  }
  if ("browserExtensionIds" in p) next.browserExtensionIds = strings(p.browserExtensionIds, isExtensionId);
  if ("browserFolders" in p) next.browserFolders = strings(p.browserFolders, isFolder);
  if ("snippetApps" in p) next.snippetApps = readSnippetApps(p.snippetApps);
  for (const k of ["launchAtLogin", "startInTray", "fillPressEnter", "sshAgent", "sshApprovalAllApps", "sshHostConfig", "quickAccessWebsite", "cliUnlock", "browserUnlock", "snippets", "snippetsShared", "autoUpdate"] as const) {
    if (k in p) {
      if (typeof p[k] !== "boolean") throw new Error(`Invalid value for ${k}`);
      next[k] = p[k] as boolean;
    }
  }
  return next;
}
