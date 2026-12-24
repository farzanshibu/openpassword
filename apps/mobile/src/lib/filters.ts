import { CATEGORY_MAP, activeTemplates, itemHasTag, itemState, type CategoryId, type Item, type Vault, msg, t } from "@openpassword/core";

/** /items?filter=… : all | favorites | archive | trash | category:LOGIN | vault:<id> | tag:<path> */
export function filterItems(items: Item[], filter: string): Item[] {
  const active = (i: Item) => itemState(i) === "active" && !i.template;
  if (filter === "templates") return activeTemplates(items);
  if (filter === "favorites") return items.filter((i) => active(i) && i.favorite);
  if (filter === "archive") return items.filter((i) => itemState(i) === "archived");
  if (filter === "trash") return items.filter((i) => itemState(i) === "trashed");
  if (filter.startsWith("category:")) return items.filter((i) => active(i) && i.category === filter.slice(9));
  if (filter.startsWith("vault:")) return items.filter((i) => active(i) && i.vaultId === filter.slice(6));
  if (filter.startsWith("tag:")) return items.filter((i) => active(i) && itemHasTag(i, filter.slice(4)));
  if (filter.startsWith("ids:")) {
    const ids = new Set(filter.slice(4).split(","));
    return items.filter((i) => ids.has(i.id));
  }
  return items.filter(active);
}

export function filterTitle(filter: string, vaults: Vault[]): string {
  if (filter === "favorites") return t("Favorites");
  if (filter === "templates") return t("Templates");
  if (filter === "archive") return t("Archive");
  if (filter === "trash") return t("Recently Deleted");
  if (filter.startsWith("category:")) return t(CATEGORY_MAP[filter.slice(9) as CategoryId]?.plural ?? msg("Items"));
  if (filter.startsWith("vault:")) return vaults.find((v) => v.id === filter.slice(6))?.name ?? t("Vault");
  if (filter.startsWith("tag:")) return filter.slice(4).split("/").pop() ?? t("Tag");
  return t("All Items");
}
