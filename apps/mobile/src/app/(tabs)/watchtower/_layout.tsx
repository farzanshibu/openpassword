import { Stack } from "expo-router";
import { useStackOptions } from "@/ui/nav";
import { t } from "@openpassword/core";

export default function WatchtowerLayout() {
  const stack = useStackOptions();
  return (
    <Stack screenOptions={stack}>
      <Stack.Screen name="index" options={{ title: t("Watchtower"), headerLargeTitleEnabled: true }} />
      <Stack.Screen name="[kind]" options={{ title: "" }} />
    </Stack>
  );
}
