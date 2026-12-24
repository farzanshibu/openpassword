import { Stack } from "expo-router";
import { useStackOptions } from "@/ui/nav";
import { Platform } from "react-native";
import { t } from "@openpassword/core";

export default function SettingsLayout() {
  const stack = useStackOptions();
  return (
    <Stack screenOptions={stack}>
      <Stack.Screen name="index" options={{ title: t("Settings"), headerLargeTitleEnabled: true }} />
      <Stack.Screen name="security" options={{ title: t("Security") }} />
      <Stack.Screen name="items" options={{ title: t("Items & Reminders") }} />
      <Stack.Screen name="watch" options={{ title: Platform.OS === "ios" ? t("Apple Watch") : t("Watch") }} />
      <Stack.Screen name="autofill" options={{ title: t("Autofill & Passkeys") }} />
      <Stack.Screen name="appearance" options={{ title: t("Appearance") }} />
      <Stack.Screen name="language" options={{ title: t("Language") }} />
      <Stack.Screen name="accounts" options={{ title: t("Accounts") }} />
      <Stack.Screen name="travel" options={{ title: t("Travel Mode") }} />
      <Stack.Screen name="about" options={{ title: t("About") }} />
      <Stack.Screen name="selftest" options={{ title: t("Crypto Self-Test") }} />
    </Stack>
  );
}
