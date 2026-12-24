"use client";
import { create } from "zustand";
import type { CategoryId, Item } from "@openpassword/core";
import { toast } from "@/components/ui/toast";
import { useVault } from "@/lib/vault";
import { t } from "@openpassword/core";

export type SettingsTab = "account" | "general" | "security" | "recovery" | "appearance" | "watchtower" | "devices" | "import" | "export" | "shortcuts";

interface UIState {
  query: string;
  /** extra items selected with ⌘/Shift-click (the route's itemId is the primary selection) */
  selection: string[];
  /** id of the item being edited in the detail pane */
  editingId: string | null;
  /** new item flow: picker → editor */
  newItem: { open: boolean; category: CategoryId | null; vaultId?: string; draft?: Item; /** start from this template */ templateId?: string };
  settings: SettingsTab | null;
  generatorOpen: boolean;
  shareItemId: string | null;
  /** the item whose links are listed */
  shareHistoryId: string | null;
  historyItemId: string | null;
  moveIds: string[] | null;
  vaultDialog: { mode: "create" } | { mode: "edit"; id: string } | null;
  largeType: string | null;
  shortcutsOpen: boolean;
  /** ⌘K command palette */
  paletteOpen: boolean;
  startHereOpen: boolean;
  mobilePane: "sidebar" | "list" | "detail";
  dirty: boolean;
}

export const useUI = create<UIState>(() => ({
  query: "",
  selection: [],
  editingId: null,
  newItem: { open: false, category: null },
  settings: null,
  generatorOpen: false,
  shareItemId: null,
  shareHistoryId: null,
  historyItemId: null,
  moveIds: null,
  vaultDialog: null,
  largeType: null,
  shortcutsOpen: false,
  paletteOpen: false,
  startHereOpen: false,
  mobilePane: "list",
  dirty: false,
}));

export const ui = {
  set: useUI.setState,
  get: useUI.getState,
  openNewItem: (category: CategoryId | null = null, vaultId?: string) => {
    if (useVault.getState().offline && !useVault.getState().offlineEdits) return toast(t("You're offline. New items can be saved once OpenPassword reconnects."), { icon: "info" });
    useUI.setState({ newItem: { open: true, category, vaultId }, editingId: null });
  },
  /** the editor for a new item that starts as a copy of a template */
  openFromTemplate: (template: Item) => {
    ui.openNewItem(template.category);
    if (useUI.getState().newItem.open) useUI.setState((s) => ({ newItem: { ...s.newItem, templateId: template.id } }));
  },
  closeNewItem: () => useUI.setState({ newItem: { open: false, category: null }, dirty: false }),
};
