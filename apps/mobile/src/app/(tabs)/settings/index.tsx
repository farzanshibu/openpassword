import { router } from "expo-router";
import { useEffect, useState } from "react";
import { Alert, Platform, Text, View } from "react-native";
import { lock, signOut, useVault } from "@/lib/vault";
import { watchStatus } from "@/lib/system-hooks";
import { Avatar, I, Row, Screen, Section } from "@/ui/kit";
import { useColors } from "@/ui/theme";
import { LOCALES, t } from "@openpassword/core";

export default function Settings() {
  const c = useColors();
  const user = useVault((s) => s.user);
  const account = useVault((s) => s.account);
  const accounts = useVault((s) => s.accounts);
  const currentId = useVault((s) => s.settings.currentAccountId);
  const travel = useVault((s) => s.travelMode);
  const language = useVault((s) => s.settings.language);
  const [watch, setWatch] = useState(false);
  useEffect(() => void watchStatus().then((s) => setWatch(!!s?.supported)), []);
  const go = (p: string) => router.push(`/settings/${p}` as never);
  return (
    <Screen testID="settings">
      <Section>
        <View style={{ flexDirection: "row", alignItems: "center", padding: 14 }}>
          <Avatar name={user?.name ?? "?"} color={user?.avatarColor} size={48} />
          <View style={{ marginLeft: 12, flex: 1 }}>
            <Text style={{ color: c.text, fontSize: 17, fontWeight: "600" }}>{user?.name}</Text>
            <Text style={{ color: c.secondary, fontSize: 14 }}>{user?.email}</Text>
            <Text style={{ color: c.secondary, fontSize: 13 }}>{account?.name}</Text>
          </View>
        </View>
        <Row icon={I.person} title={t("Accounts")} value={String(accounts.length)} onPress={() => go("accounts")} />
      </Section>
      <Section>
        <Row icon={I.lock} title={t("Security")} subtitle={Platform.OS === "ios" ? t("Face ID, auto-lock, clipboard") : t("Fingerprint, auto-lock, clipboard")} onPress={() => go("security")} testID="settings-security" />
        <Row icon={I.autofill} title={t("Autofill & Passkeys")} onPress={() => go("autofill")} testID="settings-autofill" />
        <Row icon={I.bell} title={t("Items & Reminders")} subtitle={t("Default vault, nearby items, expiry reminders")} onPress={() => go("items")} testID="settings-items" />
        {watch ? <Row icon={I.watch} title={Platform.OS === "ios" ? t("Apple Watch") : t("Watch")} onPress={() => go("watch")} testID="settings-watch" /> : null}
        <Row icon={I.palette} title={t("Appearance")} onPress={() => go("appearance")} />
        <Row icon={I.language} title={t("Language")} value={LOCALES.find((l) => l.code === language)?.name ?? t("System")} onPress={() => go("language")} testID="settings-language" />
        <Row icon={I.plane} title={t("Travel Mode")} value={travel ? t("On") : t("Off")} onPress={() => go("travel")} />
        <Row icon={I.generator} title={t("Password Generator")} onPress={() => router.push("/generator")} />
        <Row icon={I.info} title={t("About")} onPress={() => go("about")} />
      </Section>
      <Section>
        <Row icon={I.lock} title={t("Lock Now")} onPress={() => lock(null)} testID="settings-lock" />
        <Row
          icon={I.signOut}
          destructive
          title={t("Sign Out of This Account")}
          onPress={() =>
            Alert.alert(t("Sign out?"), t("This removes the account, its offline copy and its autofill data from this device. You'll need your Secret Key and password to sign in again."), [
              { text: t("Cancel"), style: "cancel" },
              { text: t("Sign Out"), style: "destructive", onPress: () => currentId && void signOut(currentId) },
            ])
          }
        />
      </Section>
    </Screen>
  );
}
