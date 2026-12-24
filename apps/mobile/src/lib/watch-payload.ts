/** The items the watch app gets (pure, tests/system.test.ts); read by targets/watch/OpwWatchStore.swift. */
import { allFields, CATEGORY_MAP, formatCardNumber, isConcealedField, isEmptyField, itemSubtitle, parseOtp, vaultCan, type Field, type Item, type Vault } from "@openpassword/core";
import { builtIn } from "./labels";

export interface WatchItem {
  id: string;
  title: string;
  subtitle: string;
  category: string;
  fields: { id: string; label: string; value: string; type: "text" | "concealed" | "otp" }[];
  places: { name: string; lat: number; lng: number }[];
}

/** shown on a small screen: what's of use there, not files, passkeys, keys or links to other items */
const SKIP = new Set<Field["type"]>(["file", "passkey", "reference", "sshKey"]);

/** The marked items, with secrets only from vaults that let the person view and copy them. */
export function buildWatchPayload(items: Item[], marked: string[], vaults: Vault[]): WatchItem[] {
  const wanted = new Set(marked);
  return items
    .filter((i) => wanted.has(i.id))
    .sort((a, b) => a.title.localeCompare(b.title))
    .map((i) => {
      const secrets = vaultCan(vaults.find((v) => v.id === i.vaultId), "view_and_copy_passwords");
      const fields: WatchItem["fields"] = [];
      for (const f of allFields(i)) {
        if (SKIP.has(f.type) || isEmptyField(f) || (!secrets && isConcealedField(f))) continue;
        const a = f.address;
        const value =
          f.type === "address" && a ? [a.street, [a.city, a.state, a.zip].filter(Boolean).join(" "), a.country].filter(Boolean).join("\n") : f.type === "creditCardNumber" ? formatCardNumber(f.value) : f.value;
        if (f.type === "otp" && !parseOtp(f.value)) continue;
        fields.push({ id: f.id, label: builtIn(f.label), value, type: f.type === "otp" ? "otp" : isConcealedField(f) ? "concealed" : "text" });
      }
      if (i.notes) fields.push({ id: "notes", label: builtIn("notes"), value: i.notes.slice(0, 4000), type: i.category === "SECURE_NOTE" ? "concealed" : "text" });
      return { id: i.id, title: i.title || CATEGORY_MAP[i.category].name, subtitle: i.category === "SECURE_NOTE" ? "" : itemSubtitle(i), category: i.category, fields, places: (i.locations ?? []).map(({ name, lat, lng }) => ({ name, lat, lng })) };
    });
}
