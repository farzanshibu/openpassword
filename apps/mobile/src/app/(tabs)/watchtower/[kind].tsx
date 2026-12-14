import { Stack, useLocalSearchParams } from "expo-router";
import { FlatList, StyleSheet, Text, View } from "react-native";
import { WATCHTOWER_META, type WatchtowerKind, t } from "@openpassword/core";
import { ItemRow } from "@/components/item-row";
import { useColors } from "@/ui/theme";
import { useReport } from "@/lib/watchtower";

export default function WatchtowerKindScreen() {
  const c = useColors();
  const { kind } = useLocalSearchParams<{ kind: WatchtowerKind }>();
  const report = useReport();
  const meta = WATCHTOWER_META[kind];
  return (
    <>
      <Stack.Screen options={{ title: meta ? t(meta.title) : "" }} />
      <FlatList
        style={{ backgroundColor: c.bg }}
        contentInsetAdjustmentBehavior="automatic"
        data={report.alerts[kind] ?? []}
        keyExtractor={(i) => i.id}
        ListHeaderComponent={<Text style={{ color: c.secondary, margin: 16, fontSize: 14 }}>{meta ? t(meta.description) : ""}</Text>}
        renderItem={({ item }) => <ItemRow item={item} />}
        ItemSeparatorComponent={() => <View style={{ height: StyleSheet.hairlineWidth, backgroundColor: c.separator, marginLeft: 64 }} />}
      />
    </>
  );
}
