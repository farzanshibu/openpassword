import { router } from "expo-router";
import { Pressable, ScrollView, Text, View } from "react-native";
import { useSafeAreaInsets } from "react-native-safe-area-context";
import { takeLargeText } from "@/components/fields";
import { mono } from "@/ui/kit";
import { useColors } from "@/ui/theme";
import { t } from "@openpassword/core";

/** Large Type: each character in its own cell, digits/symbols coloured, numbered — like the desktop apps. */
export default function LargeType() {
  const c = useColors();
  const insets = useSafeAreaInsets();
  const chars = [...takeLargeText()];
  return (
    <Pressable style={{ flex: 1, backgroundColor: c.bg }} onPress={() => router.back()} accessibilityLabel={t("Close large type")}>
      <ScrollView contentContainerStyle={{ paddingTop: insets.top + 40, paddingHorizontal: 12, flexDirection: "row", flexWrap: "wrap", justifyContent: "center" }}>
        {chars.map((ch, i) => (
          <View key={i} style={{ width: 54, height: 78, margin: 3, borderRadius: 10, backgroundColor: i % 2 ? c.card : c.cardPressed, alignItems: "center", justifyContent: "center" }}>
            <Text style={[{ fontSize: 40, color: /\d/.test(ch) ? c.pwDigit : /[A-Za-z]/.test(ch) ? c.text : c.pwSymbol }, mono]}>{ch === " " ? "␣" : ch}</Text>
            <Text style={{ fontSize: 10, color: c.secondary }}>{i + 1}</Text>
          </View>
        ))}
      </ScrollView>
      <Text style={{ color: c.secondary, textAlign: "center", paddingBottom: insets.bottom + 16 }}>{t("Tap anywhere to close")}</Text>
    </Pressable>
  );
}
