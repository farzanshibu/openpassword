import { router } from "expo-router";
import { useState } from "react";
import { Pressable, Text, View } from "react-native";
import { itemSubtitle, type Item, t } from "@openpassword/core";
import { Icon, I, ItemIcon } from "@/ui/kit";
import { useVault } from "@/lib/vault";
import { useColors } from "@/ui/theme";

/** `detail` replaces the user name / card number line (e.g. with a place), and is never hidden. */
export function ItemRow({ item, onPress, detail }: { item: Item; onPress?: () => void; detail?: string }) {
  const c = useColors();
  const hide = useVault((s) => s.settings.hideDetails);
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
        <Detail text={detail ?? itemSubtitle(item)} hide={hide && !detail} />
      </View>
      {item.favorite ? <Icon name={I.star} size={14} color={c.warning} /> : null}
    </Pressable>
  );
}

/** The second line of a row. With "Hide usernames and card numbers" on, it's dots that show the text while touched. */
function Detail({ text, hide }: { text: string; hide: boolean }) {
  const c = useColors();
  const [touched, setTouched] = useState(false);
  const style = { color: c.secondary, fontSize: 13, marginTop: 2 };
  if (!hide || !text) return <Text numberOfLines={1} style={style}>{text || " "}</Text>;
  return (
    <Pressable
      testID="hidden-detail"
      accessibilityRole="button"
      accessibilityLabel={t("Hidden. Touch and hold to show.")}
      hitSlop={{ top: 4, bottom: 10 }}
      onPressIn={() => setTouched(true)}
      onPressOut={() => setTouched(false)}
      style={{ alignSelf: "flex-start", maxWidth: "100%" }}
    >
      <Text numberOfLines={1} style={style}>{touched ? text : "••••••••••"}</Text>
    </Pressable>
  );
}
