import { Platform } from "react-native";
import { useColors } from "./theme";

/**
 * Stack options shared by every navigator. iOS keeps the system (Liquid Glass) navigation bar and gets explicit
 * title / large-title colours — a custom header background made the large titles render blank on iOS 26+.
 */
export function useStackOptions() {
  const c = useColors();
  return {
    headerBackButtonDisplayMode: "minimal" as const,
    headerTintColor: c.accent,
    headerTitleStyle: { color: c.text, fontWeight: "600" as const },
    headerLargeTitleStyle: { color: c.text, fontWeight: "800" as const },
    headerShadowVisible: false,
    headerLargeTitleShadowVisible: false,
    ...(Platform.OS === "android" ? { headerStyle: { backgroundColor: c.bg } } : {}),
    contentStyle: { backgroundColor: c.bg },
  };
}
