import { Stack, router, useLocalSearchParams } from "expo-router";
import { Text, useWindowDimensions, View } from "react-native";
import { fieldByLabel, t, wifiQrText } from "@openpassword/core";
import { can, useVault } from "@/lib/vault";
import { QrCode } from "@/components/qr";
import { Button, Empty, I, Screen } from "@/ui/kit";
import { useColors } from "@/ui/theme";

/** The QR code that joins a Wireless Router item's network: another phone's camera reads it. */
export default function WifiQr() {
  const c = useColors();
  const { width } = useWindowDimensions();
  const { id } = useLocalSearchParams<{ id: string }>();
  const item = useVault((s) => s.items[id]);
  const text = item && can(item.vaultId, "view_and_copy_passwords") ? wifiQrText(item) : null;
  if (!item || !text) return <Empty icon={I.qr} title={t("No network to show")} />;
  return (
    <Screen testID="wifi-qr">
      <Stack.Screen options={{ headerRight: () => <Button title={t("Done")} kind="plain" onPress={() => router.back()} style={{ paddingVertical: 4, paddingHorizontal: 4 }} /> }} />
      <View style={{ alignItems: "center", marginTop: 24, marginHorizontal: 24 }}>
        <QrCode text={text} size={Math.min(width - 48, 360)} label={t("QR code to join {network}", { network: fieldByLabel(item, "network name")?.value ?? "" })} />
        <Text style={{ color: c.text, fontSize: 20, fontWeight: "700", marginTop: 20, textAlign: "center" }}>{fieldByLabel(item, "network name")?.value}</Text>
        <Text style={{ color: c.secondary, fontSize: 14, marginTop: 8, textAlign: "center", lineHeight: 20 }}>{t("Point another phone's camera at this code to join the network. The code contains the Wi-Fi password.")}</Text>
      </View>
    </Screen>
  );
}
