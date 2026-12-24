"use client";
import { useMemo } from "react";
import { getUsername, groupItems, itemHasTag, matchesQuery, primaryUrl, sortItems, t, type Item, type ItemGroup } from "@openpassword/core";
import { useVault } from "@/lib/vault";
import { usePrefs } from "@/lib/prefs";
import { useAccountPrefs } from "@/lib/account-prefs";
import { sortByUse } from "@/lib/item-use";
import { useRoute, type View } from "@/lib/router";
import { useUI } from "./ui-store";
import { useWatchtower } from "./use-watchtower";
import { signInSearchText } from "./social-login";
import { useCollectionVaultIds } from "./collections";

const isActive = (i: Item) => !i.trashedAt && !i.archivedAt && !i.template;

export function filterByView(items: Item[], view: View, alerts?: Record<string, Item[]>): Item[] {
  switch (view.kind) {
    case "all":
      return items.filter(isActive);
    case "favorites":
      return items.filter((i) => isActive(i) && i.favorite);
    case "environments":
      return items.filter((i) => isActive(i) && i.category === "ENVIRONMENT");
    case "templates":
      return items.filter((i) => i.template && !i.trashedAt && !i.archivedAt);
    case "vault":
      return items.filter((i) => isActive(i) && i.vaultId === view.id);
    case "tag":
      return items.filter((i) => isActive(i) && itemHasTag(i, view.path));
    case "archive":
      return items.filter((i) => i.archivedAt && !i.trashedAt);
    case "trash":
      return items.filter((i) => i.trashedAt);
    case "watchtower":
      return view.issue && alerts ? [...new Map(alerts[view.issue]?.map((i) => [i.id, i])).values()] : [];
  }
}

/** Items for the middle column: view → category filter → search → sort. */
export function useVisibleItems() {
  const allItems = useVault((s) => s.items);
  // the selected collection (see collections.tsx) limits items to its vaults
  const inCollection = useCollectionVaultIds();
  const items = useMemo(() => (inCollection ? Object.fromEntries(Object.entries(allItems).filter(([, i]) => inCollection.has(i.vaultId))) : allItems), [allItems, inCollection]);
  const vaults = useVault((s) => s.vaults);
  const route = useRoute();
  const query = useUI((s) => s.query);
  const sortKey = usePrefs((p) => p.sortKey);
  const sortDir = usePrefs((p) => p.sortDir);
  const byUse = sortKey === "recent" || sortKey === "frequent" ? sortKey : null;
  const uses = useAccountPrefs((p) => (byUse ? p.uses : null));
  const report = useWatchtower(route.view.kind === "watchtower");
  return useMemo(() => {
    const all = Object.values(items);
    let list: Item[];
    if (query.trim()) {
      const scope = ["archive", "trash", "templates"].includes(route.view.kind) ? filterByView(all, route.view) : all.filter((i) => !i.trashedAt && !i.template);
      const q = query.toLowerCase();
      list = scope.filter((i) => matchesQuery(i, query, (id) => vaults.find((v) => v.id === id)?.name) || getUsername(i).toLowerCase().includes(q) || primaryUrl(i).includes(q) || signInSearchText(i).includes(q.trim()));
    } else list = filterByView(all, route.view, report?.alerts);
    const inView = list;
    if (route.category) list = list.filter((i) => i.category === route.category);
    if (byUse && uses) {
      const { used, unused } = sortByUse(list, uses, byUse, sortDir);
      const groups: ItemGroup<Item>[] = [{ label: t("Used on this device"), items: used }, { label: t("Not used yet"), items: unused }].filter((g) => g.items.length);
      return { items: [...used, ...unused], groups, inView };
    }
    const key = sortKey === "recent" || sortKey === "frequent" ? "title" : sortKey;
    const sorted = sortItems(list, key, sortDir);
    return { items: sorted, groups: groupItems(sorted, key), inView };
  }, [items, route.view, route.category, query, sortKey, sortDir, byUse, uses, report, vaults]);
}
