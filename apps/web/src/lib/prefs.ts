"use client";
import { create } from "zustand";
import { DEFAULT_GENERATOR, type GeneratorOptions, type SortDir, type SortKey } from "@openpassword/core";

export type Theme = "system" | "light" | "dark";

/** "recent" and "frequent": by what was used on this device (item-use.ts) */
export type ListSort = SortKey | "recent" | "frequent";

export interface Prefs {
  theme: Theme;
  sortKey: ListSort;
  sortDir: SortDir;
  autoLockMinutes: number; // 0 = never
  lockOnHidden: boolean;
  clipboardClearSeconds: number; // 0 = never
  revealConcealed: boolean; // "Always show passwords and full credit card numbers"
  showSidebarCounts: boolean;
  sidebarCollapsed: boolean;
  collapsed: Record<string, boolean>; // sidebar sections
  generator: GeneratorOptions;
  watchtower: { pwned: boolean; breaches: boolean; twoFactor: boolean; unsecured: boolean };
  dismissedStartHere: boolean;
  startHereDone: string[];
  compact: boolean;
  /** website logos, downloaded through this OpenPassword server */
  websiteIcons: boolean;
  listWidth: number;
  /** keep an encrypted copy of unlocked accounts on this device, to unlock and read them without the server */
  offlineAccess: boolean;
}

export const DEFAULT_PREFS: Prefs = {
  theme: "system",
  sortKey: "createdAt",
  sortDir: "desc",
  autoLockMinutes: 10,
  lockOnHidden: false,
  clipboardClearSeconds: 90,
  revealConcealed: false,
  showSidebarCounts: false,
  sidebarCollapsed: false,
  collapsed: {},
  generator: DEFAULT_GENERATOR,
  watchtower: { pwned: false, breaches: false, twoFactor: true, unsecured: true },
  dismissedStartHere: false,
  startHereDone: [],
  compact: false,
  websiteIcons: true,
  listWidth: 320,
  offlineAccess: true,
};

const KEY = "opw.prefs";

function load(): Prefs {
  try {
    const p = JSON.parse(localStorage.getItem(KEY) || "{}");
    delete p.siteIcons; // the earlier setting for icons from a third-party service
    return { ...DEFAULT_PREFS, ...p, generator: { ...DEFAULT_GENERATOR, ...p.generator }, watchtower: { ...DEFAULT_PREFS.watchtower, ...p.watchtower } };
  } catch {
    return DEFAULT_PREFS;
  }
}

export const usePrefs = create<Prefs>(() => (typeof window === "undefined" ? DEFAULT_PREFS : load()));

export function setPrefs(patch: Partial<Prefs> | ((p: Prefs) => Partial<Prefs>)) {
  const prevTheme = usePrefs.getState().theme;
  usePrefs.setState(patch);
  try {
    localStorage.setItem(KEY, JSON.stringify(usePrefs.getState()));
  } catch {
    /* storage unavailable */
  }
  if (usePrefs.getState().theme !== prevTheme) applyTheme();
}

export function applyTheme() {
  const t = usePrefs.getState().theme;
  const resolved = t === "system" ? (matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light") : t;
  document.documentElement.dataset.theme = resolved;
}

export function markStartHere(step: string) {
  setPrefs((p) => (p.startHereDone.includes(step) ? {} : { startHereDone: [...p.startHereDone, step] }));
}
