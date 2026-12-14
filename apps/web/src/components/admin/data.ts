"use client";
import { useCallback, useEffect, useRef, useState, useSyncExternalStore } from "react";
import { create } from "zustand";
import type {
  AdminVault,
  GroupInfo,
  MemberInfo,
  ServiceAccountInfo,
  UserInfo,
  UserRole,
  UserState,
  VaultAttrs,
  VaultPermission,
  VaultType,
} from "@openpassword/core";
import { api } from "@/lib/client";
import { decryptVaultAttrs, useVault } from "@/lib/vault";
import { toastError } from "@/components/ui/toast";
import type { KeyContext } from "./keys";
import { t, msg } from "@openpassword/core";
import { uiLocale } from "@/lib/locale";

// ───────────────────────────── loading ─────────────────────────────

export interface Loaded<T> {
  data: T | undefined;
  error: unknown;
  reload: () => void;
  mutate: (fn: (d: T) => T) => void;
}

/**
 * Runs `load` on mount and whenever `reload()` is called. `load` must be a stable reference
 * (module-level function or `useCallback`). Previous data stays visible while reloading.
 */
export function useLoad<T>(load: () => Promise<T>): Loaded<T> {
  const [state, setState] = useState<{ data: T | undefined; error: unknown }>({ data: undefined, error: null });
  const [tick, setTick] = useState(0);
  const loaded = useRef(false);
  useEffect(() => {
    let alive = true;
    load().then(
      (data) => {
        if (!alive) return;
        loaded.current = true;
        setState({ data, error: null });
      },
      (error: unknown) => {
        if (!alive) return;
        // First load failures are shown inline; later ones keep the stale data and toast.
        if (loaded.current) toastError(error);
        setState((s) => ({ ...s, error }));
      },
    );
    return () => {
      alive = false;
    };
  }, [load, tick]);
  const reload = useCallback(() => {
    setState((s) => (s.error ? { ...s, error: null } : s));
    setTick((t_) => t_ + 1);
  }, []);
  const mutate = useCallback((fn: (d: T) => T) => setState((s) => (s.data === undefined ? s : { ...s, data: fn(s.data) })), []);
  return { data: state.data, error: state.error, reload, mutate };
}

export const loadMembers = () => api.adminMembers();
export const loadGroups = () => api.groups();
export const loadOverview = () => api.adminOverview();
export const loadRecoveryKeys = () => api.recoveryKeys();

export interface DirectoryVault extends Omit<AdminVault, "encAttrs" | "encVaultKey"> {
  /** null when this administrator has no key for the vault */
  attrs: VaultAttrs | null;
}

/** Every shared vault in the account, with names decrypted where this administrator has access. */
export async function loadVaultDirectory(): Promise<DirectoryVault[]> {
  const list = await api.adminVaults();
  return Promise.all(
    list.map(async ({ encAttrs, encVaultKey, ...v }) => ({ ...v, attrs: await decryptVaultAttrs(v.id, encAttrs, encVaultKey) })),
  );
}

export interface PeopleIndex {
  members: MemberInfo[];
  services: ServiceAccountInfo[];
  groups: GroupInfo[];
}

/** People, service accounts and groups — used to turn ids in the activity log into names. */
export async function loadPeopleIndex(): Promise<PeopleIndex> {
  const [members, services, groups] = await Promise.all([api.adminMembers(), api.serviceAccounts().catch(() => []), api.groups().catch(() => [])]);
  return { members, services, groups };
}

// ───────────────────────────── shared admin state ─────────────────────────────

/** Badge counts shown in the sidebar. Pages that load fresher numbers update it. */
export const useAdminBadges = create<{ pending: number | null }>(() => ({ pending: null }));

export function useMe(): UserInfo {
  const me = useVault((s) => s.me);
  if (!me) throw new Error(t("The admin console requires an unlocked account"));
  return me;
}

/** The unlocked keys the admin console needs to share group, vault and recovery keys. */
export function keyContext(): KeyContext {
  const s = useVault.getState();
  if (!s.me || !s.keys) throw new Error(t("Unlock OpenPassword to continue."));
  return { api, me: s.me, keys: s.keys, vaultKeys: s.ring?.vaultKeys };
}

/** Merge a server update for the signed-in admin into the vault store (e.g. after changing their own role). */
export function patchMe(user: UserInfo) {
  const me = useVault.getState().me;
  if (me && me.id === user.id) useVault.setState({ me: { ...me, ...user } });
}

// ───────────────────────────── time ─────────────────────────────

let clock = typeof window === "undefined" ? 0 : Date.now();
const listeners = new Set<() => void>();
let timer: ReturnType<typeof setInterval> | null = null;

function subscribeClock(cb: () => void) {
  listeners.add(cb);
  if (!timer) {
    clock = Date.now();
    timer = setInterval(() => {
      clock = Date.now();
      listeners.forEach((l) => l());
    }, 30_000);
  }
  return () => {
    listeners.delete(cb);
    if (!listeners.size && timer) {
      clearInterval(timer);
      timer = null;
    }
  };
}

/** Current time, refreshed every 30 seconds (keeps "5 min ago" labels honest without impure renders). */
export const useNow = () => useSyncExternalStore(subscribeClock, () => clock, () => 0);

export function relTime(ts: number | null | undefined, now: number): string {
  if (!ts) return t("Never");
  const s = Math.round((now - ts) / 1000);
  if (s < 45) return t("Just now");
  const m = Math.round(s / 60);
  if (m < 60) return t("{m} min ago", { m });
  const h = Math.round(m / 60);
  if (h < 24) return t("{h} hr ago", { h });
  const d = Math.round(h / 24);
  if (d === 1) return t("Yesterday");
  if (d < 7) return t("{d} days ago", { d });
  return fmtDate(ts, now);
}

export function fmtDate(ts: number, now?: number): string {
  const d = new Date(ts);
  const sameYear = now ? d.getFullYear() === new Date(now).getFullYear() : false;
  return d.toLocaleDateString(uiLocale(), sameYear ? { month: "short", day: "numeric" } : { month: "short", day: "numeric", year: "numeric" });
}

export const fullTime = (ts: number) => new Date(ts).toLocaleString(uiLocale(), { dateStyle: "medium", timeStyle: "short" });

export function dayLabel(ts: number, now: number): string {
  const d = new Date(ts);
  const today = new Date(now);
  const startOf = (x: Date) => new Date(x.getFullYear(), x.getMonth(), x.getDate()).getTime();
  const diff = Math.round((startOf(today) - startOf(d)) / 864e5);
  if (diff === 0) return t("Today");
  if (diff === 1) return t("Yesterday");
  return d.toLocaleDateString(uiLocale(), { weekday: "long", month: "long", day: "numeric", ...(d.getFullYear() !== today.getFullYear() ? { year: "numeric" } : {}) });
}

// ───────────────────────────── labels ─────────────────────────────

export const ROLE_LABEL: Record<UserRole, string> = { owner: msg("Owner"), admin: msg("Administrator"), member: msg("Member"), guest: msg("Guest") };

export const ROLE_HINT: Record<UserRole, string> = {
  owner: msg("Full control of the account, including other owners."),
  admin: msg("Manages people, groups, vaults and account settings."),
  member: msg("Uses the vaults they've been given access to."),
  guest: msg("Uses one shared vault. No Personal vault, can't see other people, groups or vaults, and can't share items."),
};

export const STATE_LABEL: Record<UserState, string> = {
  active: msg("Active"),
  invited: msg("Pending"),
  suspended: msg("Suspended"),
  recovery: msg("Recovery started"),
  recovery_pending: msg("Recovery ready to complete"),
};

export const PERMISSION_LABEL: Record<VaultPermission, string> = { view: msg("Can view"), edit: msg("Can edit"), manage: msg("Can manage") };

export const PERMISSION_HINT: Record<VaultPermission, string> = {
  view: msg("View and copy items"),
  edit: msg("Create, edit, archive and delete items"),
  manage: msg("Edit items and manage who has access"),
};

export const VAULT_TYPE_LABEL: Record<VaultType, string> = { personal: msg("Personal"), shared: msg("Shared"), everyone: msg("Everyone") };

export const isServiceEmail = (email: string) => email.endsWith("@service.openpassword.local");

