import { Stack, useLocalSearchParams } from "expo-router";
import { useEffect, useMemo, useRef, useState } from "react";
import { FlatList, StyleSheet, Text, View } from "react-native";
import type { SearchBarCommands } from "react-native-screens";
import { itemState, matchesQuery, sortItems, t } from "@openpassword/core";
import { shownCollection, shownItems, useVault } from "@/lib/vault";
import { ItemRow } from "@/components/item-row";
import { Empty, I } from "@/ui/kit";
import { useColors } from "@/ui/theme";

export default function Search() {
  const c = useColors();
  const itemsMap = useVault((s) => s.items);
  const vaults = useVault((s) => s.vaults);
  const recent = useVault((s) => s.local.recent);
  const collections = useVault((s) => s.collections);
  const local = useVault((s) => s.local);
  const collection = shownCollection({ collections, local });
  const [q, setQ] = useState("");
  const results = useMemo(() => {
    const active = shownItems(itemsMap, collection).filter((i) => itemState(i) === "active" && !i.template);
    if (!q.trim()) {
      // opened here lately (ids in the order of opening), or what changed last on a new device
      const opened = recent.map((id) => itemsMap[id]).filter((i) => i && active.includes(i));
      return opened.length ? opened : sortItems(active, "updatedAt", "desc").slice(0, 15);
    }
    return sortItems(active.filter((i) => matchesQuery(i, q, (id) => vaults.find((v) => v.id === id)?.name)), "title", "asc");
  }, [itemsMap, collection, vaults, q, recent]);

  // a search from Siri, Shortcuts or an app shortcut; `at` makes the same words a new search
  const link = useLocalSearchParams<{ q?: string; at?: string }>();
  const bar = useRef<SearchBarCommands>(null);
  const [seen, setSeen] = useState<string | undefined>(undefined);
  if (link.at !== seen) {
    setSeen(link.at);
    setQ(link.q ?? "");
  }
  useEffect(() => {
    if (!link.at) return;
    // the native search bar has to be on screen first
    const timer = setTimeout(() => {
      if (link.q) bar.current?.setText(link.q);
      else bar.current?.focus();
    }, 400);
    return () => clearTimeout(timer);
  }, [link.at, link.q]);
  return (
    <>
      <Stack.Screen
        options={{
          headerSearchBarOptions: {
            ref: bar as never,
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
        ListHeaderComponent={!q.trim() && results.length ? <Text style={{ color: c.secondary, fontSize: 13, fontWeight: "600", marginHorizontal: 16, marginVertical: 8 }}>{results[0] && recent.includes(results[0].id) ? t("Recently Opened") : t("Recently Changed")}</Text> : undefined}
        renderItem={({ item }) => <ItemRow item={item} />}
        ItemSeparatorComponent={() => <View style={{ height: StyleSheet.hairlineWidth, backgroundColor: c.separator, marginLeft: 64 }} />}
        ListEmptyComponent={<Empty icon={I.search} title={q ? t("No results") : t("Search your vaults")} subtitle={q ? t("Nothing matches “{query}”.", { query: q }) : undefined} />}
      />
    </>
  );
}
