import { router } from "expo-router";
import { Text, View } from "react-native";
import { useSafeAreaInsets } from "react-native-safe-area-context";
import { Button, I } from "@/ui/kit";
import { Logo } from "@/ui/logo";
import { useColors } from "@/ui/theme";
import { t } from "@openpassword/core";

export default function Welcome() {
  const c = useColors();
  const insets = useSafeAreaInsets();
  return (
    <View style={{ flex: 1, backgroundColor: c.bg, paddingTop: insets.top + 80, paddingBottom: insets.bottom + 24, paddingHorizontal: 24 }}>
      <View style={{ flex: 1, alignItems: "center" }}>
        <Logo size={84} />
        <Text style={{ color: c.secondary, fontSize: 17, textAlign: "center", marginTop: 16, lineHeight: 24 }}>
          {t("Your passwords, passkeys and private documents, end-to-end encrypted on your own server.")}
        </Text>
      </View>
      <Button title={t("Scan Setup Code")} icon={I.qr} onPress={() => router.push("/scan")} testID="welcome-scan" />
      <View style={{ height: 12 }} />
      <Button title={t("Enter Details Manually")} kind="secondary" onPress={() => router.push("/sign-in")} testID="welcome-manual" />
      <Text style={{ color: c.secondary, fontSize: 13, textAlign: "center", marginTop: 16, lineHeight: 18 }}>
        {t("On a device that’s signed in, open OpenPassword → Settings → Devices → Set up another device to show your setup code.")}
      </Text>
    </View>
  );
}
