"use client";
/**
 * Settings and traces of use that belong to one account on this device: the vault new items go into, what the app
 * opens to, and which items were used here. Kept in localStorage in the clear, so ids only: nothing from an item or a
 * vault. Removed when the account is removed from the device (sign-out); items that go away are forgotten at the next
 * sync (also the ones Travel Mode hides).
 */
import { create } from "zustand";
import { vaultCan, type Item } from "@openpassword/core";
import { addUse, keepUses, readUses, recentIds, RECENT_LIMIT, type ItemUses } from "./item-use";
import { personalVault, useVault } from "./vault";

/** "last", "all", "favorites" or "vault:<id>" */
export type OpenTo = "last" | "all" | "favorites" | `vault:${string}`;

export interface AccountPrefs {
  defaultVault: string | null;
  openTo: OpenTo;
  /** the last view, as "all", "favorites", "vault:<id>"… (never a tag: that's text from the items) */
  lastView: string;
  uses: ItemUses;
}

const DEFAULTS: AccountPrefs = { defaultVault: null, openTo: "all", lastView: "all", uses: {} };
const keyOf = (userId: string) => `opw.account.${userId}`;

function read(userId: string): AccountPrefs {
  try {
    const p = JSON.parse(localStorage.getItem(keyOf(userId)) || "{}") as Partial<AccountPrefs>;
    const text = (v: unknown, d: string) => (typeof v === "string" ? v : d);
    return {
      defaultVault: typeof p.defaultVault === "string" ? p.defaultVault : null,
      openTo: /^(last|all|favorites|vault:.+)$/.test(text(p.openTo, "")) ? p.openTo! : "all",
      lastView: text(p.lastView, "all"),
      uses: readUses(p.uses),
    };
  } catch {
    return DEFAULTS;
  }
}

const store = create<{ userId: string | null; prefs: AccountPrefs }>(() => ({ userId: null, prefs: DEFAULTS }));

const me = () => useVault.getState().me?.id ?? null;

export function accountPrefs(): AccountPrefs {
  const userId = me();
  if (!userId) return DEFAULTS;
  const s = store.getState();
  return s.userId === userId ? s.prefs : cached(userId);
}

export function useAccountPrefs<T>(pick: (p: AccountPrefs) => T): T {
  const userId = useVault((s) => s.me?.id ?? null);
  return store((s) => pick(s.userId === userId ? s.prefs : userId ? cached(userId) : DEFAULTS));
}
/** until something changes: the same object on every render */
let first: { userId: string; prefs: AccountPrefs } | null = null;
const cached = (userId: string) => (first?.userId === userId ? first : (first = { userId, prefs: read(userId) })).prefs;

export function setAccountPrefs(change: (p: AccountPrefs) => Partial<AccountPrefs>) {
  const userId = me();
  if (!userId) return;
  const now = read(userId); // another tab may have written
  const patch = change(now);
  if (!Object.keys(patch).length) return;
  const prefs = { ...now, ...patch };
  store.setState({ userId, prefs });
  first = null;
  try {
    localStorage.setItem(keyOf(userId), JSON.stringify(prefs));
  } catch {
    /* storage unavailable */
  }
}

export function forgetAccountPrefs(userId: string | undefined) {
  if (!userId) return;
  try {
    localStorage.removeItem(keyOf(userId));
  } catch {
    /* storage unavailable */
  }
  first = null;
  if (store.getState().userId === userId) store.setState({ userId: null, prefs: DEFAULTS });
}

// ───────────────────────────── items used here ─────────────────────────────

/** An item was opened, copied from or filled on this device. */
export function noteUse(item: Pick<Item, "id">) {
  if (useVault.getState().items[item.id]) setAccountPrefs((p) => ({ uses: addUse(p.uses, item.id) }));
}

/** After a sync: ids of items that are gone don't stay on the device. */
export function forgetGoneItems() {
  const { items } = useVault.getState();
  setAccountPrefs((p) => {
    const uses = keepUses(p.uses, (id) => !!items[id]);
    return uses === p.uses ? {} : { uses };
  });
}

export const clearUses = () => setAccountPrefs(() => ({ uses: {} }));

/** The items opened or used last on this device, that are still in use. */
export const recentItems = (uses: ItemUses, items: Record<string, Item>): Item[] =>
  recentIds(uses).map((id) => items[id]).filter((i) => i && !i.trashedAt && !i.archivedAt && !i.template).slice(0, RECENT_LIMIT);

// ───────────────────────────── default vault ─────────────────────────────

/** Where new items go unless something else was asked for: the vault chosen for this device while I can add to it, else Personal. */
export function defaultVault() {
  const { vaults } = useVault.getState();
  const chosen = vaults.find((v) => v.id === accountPrefs().defaultVault);
  if (chosen && vaultCan(chosen, "create_items")) return chosen;
  const personal = personalVault();
  return personal && vaultCan(personal, "create_items") ? personal : (vaults.find((v) => vaultCan(v, "create_items")) ?? personal);
}
