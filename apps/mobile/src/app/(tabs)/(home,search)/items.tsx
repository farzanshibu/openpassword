import { Stack, router, useLocalSearchParams } from "expo-router";
import { useMemo, useState } from "react";
import { RefreshControl, SectionList, StyleSheet, Text, View } from "react-native";
import { groupItems, sortItems, type SortKey, msg, t } from "@openpassword/core";
import { filterItems, filterTitle } from "@/lib/filters";
import { shownCollection, shownItems, sync, useVault } from "@/lib/vault";
import { ItemRow } from "@/components/item-row";
import { Empty, I, IconButton } from "@/ui/kit";
import { useColors } from "@/ui/theme";

const SORTS: SortKey[] = ["title", "updatedAt", "createdAt", "category"];
const SORT_LABEL: Record<SortKey, string> = { title: msg("Title"), updatedAt: msg("Date Modified"), createdAt: msg("Date Created"), category: msg("Category") };

export default function Items() {
  const c = useColors();
  const { filter = "all" } = useLocalSearchParams<{ filter?: string }>();
  const itemsMap = useVault((s) => s.items);
  const vaults = useVault((s) => s.vaults);
  const collections = useVault((s) => s.collections);
  const local = useVault((s) => s.local);
  const collection = shownCollection({ collections, local });
  const [sort, setSort] = useState<SortKey>("title");
  const [refreshing, setRefreshing] = useState(false);

  const sections = useMemo(() => {
    const list = sortItems(filterItems(shownItems(itemsMap, collection), filter), sort, sort === "title" || sort === "category" ? "asc" : "desc");
    return groupItems(list, sort).map((g) => ({ title: t(g.label), data: g.items }));
  }, [itemsMap, collection, filter, sort]);

  const category = filter.startsWith("category:") ? filter.slice(9) : null;

  return (
    <>
      <Stack.Screen
        options={{
          title: filterTitle(filter, vaults),
          headerRight: () => (
            <View style={{ flexDirection: "row" }}>
              <IconButton icon={I.sliders} label={t("Sort: {key}", { key: t(SORT_LABEL[sort]) })} onPress={() => setSort(SORTS[(SORTS.indexOf(sort) + 1) % SORTS.length])} />
              {filter !== "trash" && filter !== "archive" ? (
                <IconButton icon={I.add} label={filter === "templates" ? t("New Template") : t("New Item")} onPress={() => router.push({ pathname: "/new-item", params: filter === "templates" ? { template: "new" } : category ? { category } : {} })} />
              ) : null}
            </View>
          ),
        }}
      />
      <SectionList
        style={{ backgroundColor: c.bg }}
        contentInsetAdjustmentBehavior="automatic"
        sections={sections}
        keyExtractor={(i) => i.id}
        stickySectionHeadersEnabled
        refreshControl={<RefreshControl refreshing={refreshing} onRefresh={async () => { setRefreshing(true); await sync(false); setRefreshing(false); }} />}
        ListHeaderComponent={<Text style={{ color: c.secondary, fontSize: 12, marginHorizontal: 16, marginVertical: 8 }}>{t("Sorted by {key}", { key: t(SORT_LABEL[sort]) })}</Text>}
        renderSectionHeader={({ section }) => (
          <View style={{ backgroundColor: c.bg, paddingHorizontal: 16, paddingVertical: 4 }}>
            <Text style={{ color: c.secondary, fontWeight: "600", fontSize: 13 }}>{section.title}</Text>
          </View>
        )}
        ItemSeparatorComponent={() => <View style={{ height: StyleSheet.hairlineWidth, backgroundColor: c.separator, marginLeft: 64 }} />}
        renderItem={({ item }) => <ItemRow item={item} />}
        ListEmptyComponent={<Empty icon={I.vault} title={t("No items")} subtitle={filter === "trash" ? t("Deleted items stay here for 30 days.") : t("Tap + to add one.")} />}
      />
    </>
  );
}
