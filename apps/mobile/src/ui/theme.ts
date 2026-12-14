import { useColorScheme } from "react-native";
import type { CategoryId } from "@openpassword/core";
import { useVault } from "@/lib/vault";

/** Brand blue, the web app's --accent (apps/web/src/app/globals.css). */
export const ACCENT = "#0d5be9";

// Same palette as the web app (shadcn/ui theme tokens in apps/web/src/app/globals.css), light and dark.
const light = {
  scheme: "light" as "light" | "dark",
  bg: "#ececee", // --bg-app
  card: "#ffffff", // --bg-pane
  cardPressed: "#e4e4e7", // --bg-hover
  elevated: "#f6f6f7", // --bg-card
  text: "#1b1b1d", // --fg
  secondary: "#5f5f66", // --fg2
  tertiary: "#8e8e96", // --fg3
  separator: "#e1e1e5", // --line
  accent: ACCENT, // icons, links, selected states
  fill: ACCENT, // filled buttons
  accentText: "#ffffff",
  accentSoft: "#e3ecfd", // --bg-addmore
  label: "#6750d8", // --label (field labels)
  danger: "#d92d20",
  success: "#1f9e60",
  warning: "#c27a00",
  input: "#f2f2f4", // --bg-input
  inputBorder: "#c9c9cf", // --line-strong
  overlay: "rgba(0,0,0,0.35)",
  pwDigit: "#0d5be9",
  pwSymbol: "#d92d20",
  toast: "#2f2f31",
};

const dark: typeof light = {
  scheme: "dark",
  bg: "#101010",
  card: "#1d1d1d",
  cardPressed: "#262626",
  elevated: "#262626",
  text: "#f2f2f2",
  secondary: "#a3a3a3",
  tertiary: "#6f6f6f",
  separator: "#333333",
  accent: "#6aa1ff", // --link: blue text on dark
  fill: ACCENT,
  accentText: "#ffffff",
  accentSoft: "#24395f",
  label: "#ab9bff",
  danger: "#ff5a4f",
  success: "#3ccf7f",
  warning: "#f5b83d",
  input: "#191919",
  inputBorder: "#4a4a4a",
  overlay: "rgba(0,0,0,0.55)",
  pwDigit: "#6aa1ff",
  pwSymbol: "#ff6b61",
  toast: "#3a3a3c",
};

export type Colors = typeof light;

export function useScheme(): "light" | "dark" {
  const sys = useColorScheme();
  const pref = useVault((s) => s.settings.appearance);
  if (pref === "light" || pref === "dark") return pref;
  return sys === "dark" ? "dark" : "light";
}

export function useColors(): Colors {
  return useScheme() === "dark" ? dark : light;
}

export interface SymbolPair {
  ios: string;
  android: string;
}

/** Category icon (SF Symbol / Material Symbol) and tile colour. */
export const CATEGORY_STYLE: Record<CategoryId, { icon: SymbolPair; color: string }> = {
  LOGIN: { icon: { ios: "key.fill", android: "key" }, color: "#0A6CF0" },
  SECURE_NOTE: { icon: { ios: "note.text", android: "description" }, color: "#E5A00B" },
  CREDIT_CARD: { icon: { ios: "creditcard.fill", android: "credit_card" }, color: "#2E9E5B" },
  IDENTITY: { icon: { ios: "person.text.rectangle.fill", android: "badge" }, color: "#7C5CFF" },
  API_CREDENTIAL: { icon: { ios: "chevron.left.forwardslash.chevron.right", android: "code" }, color: "#3D4B5C" },
  DOCUMENT: { icon: { ios: "doc.fill", android: "description" }, color: "#5F6B7A" },
  BANK_ACCOUNT: { icon: { ios: "building.columns.fill", android: "account_balance" }, color: "#11806A" },
  CRYPTO_WALLET: { icon: { ios: "bitcoinsign.circle.fill", android: "currency_bitcoin" }, color: "#F08C00" },
  DATABASE: { icon: { ios: "cylinder.split.1x2.fill", android: "database" }, color: "#3A6EA5" },
  DRIVER_LICENSE: { icon: { ios: "car.fill", android: "directions_car" }, color: "#C2410C" },
  EMAIL_ACCOUNT: { icon: { ios: "envelope.fill", android: "mail" }, color: "#0891B2" },
  MEDICAL_RECORD: { icon: { ios: "cross.case.fill", android: "medical_services" }, color: "#DC2626" },
  MEMBERSHIP: { icon: { ios: "person.crop.square.filled.and.at.rectangle", android: "card_membership" }, color: "#9333EA" },
  OUTDOOR_LICENSE: { icon: { ios: "leaf.fill", android: "forest" }, color: "#4D7C0F" },
  PASSPORT: { icon: { ios: "globe", android: "public" }, color: "#1E3A8A" },
  PASSWORD: { icon: { ios: "lock.fill", android: "password" }, color: "#475569" },
  REWARD_PROGRAM: { icon: { ios: "gift.fill", android: "redeem" }, color: "#DB2777" },
  SSH_KEY: { icon: { ios: "terminal.fill", android: "terminal" }, color: "#111827" },
  SERVER: { icon: { ios: "server.rack", android: "dns" }, color: "#334155" },
  SOCIAL_SECURITY_NUMBER: { icon: { ios: "person.badge.shield.checkmark.fill", android: "verified_user" }, color: "#0F766E" },
  SOFTWARE_LICENSE: { icon: { ios: "app.badge.fill", android: "apps" }, color: "#2563EB" },
  WIRELESS_ROUTER: { icon: { ios: "wifi.router.fill", android: "router" }, color: "#0369A1" },
  ENVIRONMENT: { icon: { ios: "curlybraces", android: "data_object" }, color: "#047857" },
};

export const S = {
  radius: 12,
  pad: 16,
};
