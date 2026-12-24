/** What Spotlight may know of the vault (pure, tests/system.test.ts): titles and user names, nothing else. */
import { getUsername, t, type Item } from "@openpassword/core";
import type { SpotlightEntry } from "../../modules/opw-system/src/OpwSystemModule";

export const spotlightEntries = (items: Item[]): SpotlightEntry[] =>
  items.map((i) => ({ id: i.id, title: i.title || t("Untitled"), detail: i.category === "LOGIN" ? getUsername(i) : "" })).sort((a, b) => a.id.localeCompare(b.id));
