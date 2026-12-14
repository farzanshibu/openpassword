import { Stack } from "expo-router";
import { useStackOptions } from "@/ui/nav";
import { t } from "@openpassword/core";

export const unstable_settings = {
  "(home)": { initialRouteName: "index" },
  "(search)": { initialRouteName: "search" },
};

export default function SharedLayout({ segment }: { segment: string }) {
  const stack = useStackOptions();
  const screen = segment === "(search)" ? "search" : "index";
  return (
    <Stack screenOptions={stack}>
      <Stack.Screen name={screen} options={{ title: screen === "search" ? t("Search") : t("Home"), headerLargeTitleEnabled: true }} />
      <Stack.Screen name="items" options={{ title: t("Items") }} />
    </Stack>
  );
}
