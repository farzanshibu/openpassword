import { Image } from "expo-image";
import { Text, View } from "react-native";
import { useColors } from "./theme";

const mark = require("../../assets/images/icon.png");

/** The OpenPassword app mark (brand/export/mobile) with the wordmark. */
export function Logo({ size = 72, label = true }: { size?: number; label?: boolean }) {
  const c = useColors();
  return (
    <View style={{ alignItems: "center" }}>
      <Image source={mark} style={{ width: size, height: size, borderRadius: size * 0.225 }} accessibilityLabel="OpenPassword" />
      {label ? <Text style={{ color: c.text, fontSize: size * 0.36, fontWeight: "800", marginTop: size * 0.22, letterSpacing: -0.5 }}>OpenPassword</Text> : null}
    </View>
  );
}
