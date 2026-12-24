import { Stack } from "expo-router";
import { useMemo, useState } from "react";
import { FlatList, StyleSheet, View } from "react-native";
import { itemState, matchesQuery, sortItems, t } from "@openpassword/core";
import { useVault } from "@/lib/vault";
import { ItemRow } from "@/components/item-row";
import { Empty, I } from "@/ui/kit";
import { useColors } from "@/ui/theme";

export default function Search() {
  const c = useColors();
  const itemsMap = useVault((s) => s.items);
  const vaults = useVault((s) => s.vaults);
  const [q, setQ] = useState("");
  const results = useMemo(() => {
    const active = Object.values(itemsMap).filter((i) => itemState(i) === "active");
    if (!q.trim()) return sortItems(active, "updatedAt", "desc").slice(0, 15);
    return sortItems(active.filter((i) => matchesQuery(i, q, (id) => vaults.find((v) => v.id === id)?.name)), "title", "asc");
  }, [itemsMap, vaults, q]);
  return (
    <>
      <Stack.Screen
        options={{
          headerSearchBarOptions: {
            placeholder: t("Search OpenPassword"),
            autoCapitalize: "none",
            hideWhenScrolling: false,
            onChangeText: (e) => setQ(e.nativeEvent.text),
          },
        }}
      />
      <FlatList
        style={{ backgroundColor: c.bg }}
        contentInsetAdjustmentBehavior="automatic"
        keyboardShouldPersistTaps="handled"
        data={results}
        keyExtractor={(i) => i.id}
        renderItem={({ item }) => <ItemRow item={item} />}
        ItemSeparatorComponent={() => <View style={{ height: StyleSheet.hairlineWidth, backgroundColor: c.separator, marginLeft: 64 }} />}
        ListEmptyComponent={<Empty icon={I.search} title={q ? t("No results") : t("Search your vaults")} subtitle={q ? t("Nothing matches “{query}”.", { query: q }) : undefined} />}
      />
    </>
  );
}
