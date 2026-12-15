import { router } from "expo-router";
import { Pressable, Text, View } from "react-native";
import { itemSubtitle, type Item, t } from "@openpassword/core";
import { Icon, I, ItemIcon } from "@/ui/kit";
import { useColors } from "@/ui/theme";

export function ItemRow({ item, onPress }: { item: Item; onPress?: () => void }) {
  const c = useColors();
  return (
    <Pressable
      testID={`item-${item.title}`}
      accessibilityRole="button"
      accessibilityLabel={item.title || t("Untitled")}
      onPress={onPress ?? (() => router.push({ pathname: "/item/[id]", params: { id: item.id } }))}
      style={({ pressed }) => ({ flexDirection: "row", alignItems: "center", paddingHorizontal: 16, paddingVertical: 10, backgroundColor: pressed ? c.cardPressed : c.card, transform: [{ scale: pressed ? 0.985 : 1 }] })}
    >
      <ItemIcon item={item} />
      <View style={{ flex: 1, marginLeft: 12 }}>
        <Text numberOfLines={1} style={{ color: c.text, fontSize: 16, fontWeight: "500" }}>
          {item.title || t("Untitled")}
        </Text>
        <Text numberOfLines={1} style={{ color: c.secondary, fontSize: 13, marginTop: 2 }}>
          {itemSubtitle(item) || " "}
        </Text>
      </View>
      {item.favorite ? <Icon name={I.star} size={14} color={c.warning} /> : null}
    </Pressable>
  );
}
