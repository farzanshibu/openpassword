import { DarkTheme, DefaultTheme, ThemeProvider } from "expo-router/react-navigation";
import { Stack, router, useRootNavigationState } from "expo-router";
import * as SplashScreen from "expo-splash-screen";
import { StatusBar } from "expo-status-bar";
import { useEffect, useState } from "react";
import { AppState, Appearance, Text, View } from "react-native";
import { SafeAreaProvider } from "react-native-safe-area-context";
import { init, markActive, useVault, type Phase } from "@/lib/vault";
import { installAutofillHooks, pendingInbound } from "@/lib/autofill";
import { installLinkHandling, runWaitingLink } from "@/lib/open-link";
import { installSystemHooks } from "@/lib/system-hooks";
import { Icon, I, ToastProvider } from "@/ui/kit";
import { useStackOptions } from "@/ui/nav";
import { ACCENT, useColors, useScheme } from "@/ui/theme";
import { useLocales } from "expo-localization";
import { applyLanguage } from "@/lib/i18n";
import { t } from "@openpassword/core";

SplashScreen.preventAutoHideAsync().catch(() => {});
installAutofillHooks();
installSystemHooks();

export default function RootLayout() {
  const phase = useVault((s) => s.phase);
  const appearance = useVault((s) => s.settings.appearance);
  const language = useVault((s) => s.settings.language);
  const locale = applyLanguage(language, useLocales());
  const scheme = useScheme();
  const c = useColors();
  const nav = useRootNavigationState();
  const [hidden, setHidden] = useState(false);

  useEffect(() => {
    void installLinkHandling()
      .catch(() => {})
      .then(init)
      .then(runWaitingLink)
      .finally(() => SplashScreen.hideAsync().catch(() => {}));
  }, []);

  useEffect(() => {
    Appearance.setColorScheme(appearance === "system" ? "unspecified" : appearance);
  }, [appearance]);

  // privacy screen in the app switcher
  useEffect(() => {
    const sub = AppState.addEventListener("change", (s) => setHidden(s !== "active"));
    return () => sub.remove();
  }, []);

  // route by phase
  useEffect(() => {
    if (!nav?.key || phase === "loading") return;
    if (phase === "welcome") router.replace("/welcome");
    else if (phase === "locked") router.replace("/unlock");
    else if (phase === "unlocked") {
      if (router.canDismiss()) router.dismissAll();
      router.replace("/");
      // a save request from the Android autofill service / a passkey or password saved by the iOS extension
      setTimeout(() => void pendingInbound(), 400);
      // where a Spotlight result, Siri, a shortcut, a notification or a code link wanted to go
      setTimeout(runWaitingLink, 450);
    }
  }, [phase, nav?.key]);

  const theme = scheme === "dark" ? { ...DarkTheme, colors: { ...DarkTheme.colors, primary: c.accent, background: c.bg, card: c.bg } } : { ...DefaultTheme, colors: { ...DefaultTheme.colors, primary: ACCENT, background: c.bg, card: c.bg } };

  return (
    <SafeAreaProvider>
      <ThemeProvider value={theme}>
        <ToastProvider>
          <View style={{ flex: 1, backgroundColor: c.bg }} onTouchStart={markActive}>
            {/* a new language remounts every screen (texts are read while rendering) */}
            <Navigator key={locale} phase={phase} />
            {hidden && phase === "unlocked" ? (
              <View style={{ position: "absolute", inset: 0, backgroundColor: c.bg, alignItems: "center", justifyContent: "center" }}>
                <Icon name={I.lock} size={48} color={c.accent} />
                <Text style={{ color: c.text, fontSize: 20, fontWeight: "700", marginTop: 12 }}>OpenPassword</Text>
              </View>
            ) : null}
          </View>
          <StatusBar style={scheme === "dark" ? "light" : "dark"} />
        </ToastProvider>
      </ThemeProvider>
    </SafeAreaProvider>
  );
}

function Navigator({ phase }: { phase: Phase }) {
  const stack = useStackOptions();
  return (
    <Stack screenOptions={stack}>
      <Stack.Protected guard={phase === "unlocked"}>
        <Stack.Screen name="(tabs)" options={{ headerShown: false }} />
        <Stack.Screen name="item/[id]" options={{ title: "", headerLargeTitleEnabled: false }} />
        <Stack.Screen name="edit" options={{ presentation: "modal", title: t("Edit") }} />
        <Stack.Screen name="new-item" options={{ presentation: "modal", title: t("New Item") }} />
        <Stack.Screen name="collections" options={{ presentation: "modal", title: t("Collections") }} />
        <Stack.Screen name="collection" options={{ presentation: "modal", title: t("Collection") }} />
        <Stack.Screen name="generator" options={{ presentation: "modal", title: t("Password Generator") }} />
        <Stack.Screen name="share" options={{ presentation: "modal", title: t("Share Item") }} />
        <Stack.Screen name="add-code" options={{ presentation: "modal", title: t("Add One-Time Password") }} />
        <Stack.Screen name="wifi-qr" options={{ presentation: "modal", title: t("Join Wi-Fi") }} />
        <Stack.Screen name="large-type" options={{ presentation: "fullScreenModal", headerShown: false }} />
        <Stack.Screen name="save" options={{ presentation: "modal", title: t("Save to OpenPassword") }} />
      </Stack.Protected>
      <Stack.Protected guard={phase === "locked"}>
        <Stack.Screen name="unlock" options={{ headerShown: false, animation: "fade" }} />
      </Stack.Protected>
      <Stack.Protected guard={phase === "welcome"}>
        <Stack.Screen name="welcome" options={{ headerShown: false, animation: "fade" }} />
      </Stack.Protected>
      <Stack.Screen name="sign-in" options={{ title: t("Sign In") }} />
      <Stack.Screen name="two-factor" options={{ title: t("Two-Factor Authentication") }} />
      <Stack.Screen name="scan" options={{ presentation: "fullScreenModal", headerShown: false }} />
      <Stack.Screen name="setup" options={{ headerShown: false }} />
    </Stack>
  );
}
