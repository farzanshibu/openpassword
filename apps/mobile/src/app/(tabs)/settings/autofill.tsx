import { useFocusEffect } from "expo-router";
import { useCallback, useState } from "react";
import { Alert, AppState, Platform, Text } from "react-native";
import type { AutofillStatus } from "../../../../modules/opw-autofill";
import { autofillError, autofillStatus, identityReport, openAutofillSettings, setAutofill, writeIndexNow } from "@/lib/autofill";
import { saveSettings, useVault } from "@/lib/vault";
import { Banner, Button, I, Row, Screen, Section, ToggleRow } from "@/ui/kit";
import { useColors } from "@/ui/theme";
import { t } from "@openpassword/core";

export default function AutofillSettings() {
  const c = useColors();
  const on = useVault((s) => s.settings.autofill);
  const previews = useVault((s) => s.settings.autofillPreviews);
  const quickType = useVault((s) => s.settings.quickType);
  const [status, setStatus] = useState<AutofillStatus | null>(null);
  const [report, setReport] = useState("");
  const refresh = useCallback(() => {
    void autofillStatus().then(setStatus);
    void identityReport().then(setReport);
  }, []);
  useFocusEffect(
    useCallback(() => {
      refresh();
      const sub = AppState.addEventListener("change", (s) => s === "active" && refresh());
      return () => sub.remove();
    }, [refresh]),
  );
  const ios = Platform.OS === "ios";
  const err = autofillError();
  return (
    <Screen testID="autofill-settings">
      <Section
        footer={
          ios
            ? t("OpenPassword keeps an encrypted list of your logins, passkeys, cards and addresses for the AutoFill extension. It's encrypted to a key in your Keychain that only opens with Face ID, Touch ID or your passcode.")
            : t("OpenPassword keeps an encrypted list of your logins, passkeys, cards and addresses for Android autofill. Titles and usernames are encrypted with an Android Keystore key; passwords, codes, card numbers and passkeys need your fingerprint or screen lock before they're filled.")
        }
      >
        <ToggleRow
          title={t("Use OpenPassword for Autofill")}
          value={on}
          onChange={(v) =>
            void setAutofill(v).catch((e) => Alert.alert(t("Couldn't turn on autofill"), String(e)))
          }
        />
      </Section>
      {err ? <Banner kind="danger" text={err} /> : null}
      {on ? (
        <Section
          footer={
            ios
              ? t("Usernames and website domains (never passwords) are given to iOS so it can suggest them above the keyboard. Turn this off to keep them only in OpenPassword's encrypted list.")
              : t("Off: suggestions just say “OpenPassword”, and item names appear after you unlock. On: names and usernames show before unlocking (they're still encrypted on the device).")
          }
        >
          {ios ? (
            <ToggleRow title={t("Suggestions in QuickType bar")} value={quickType} onChange={(v) => void saveSettings({ quickType: v }).then(writeIndexNow)} />
          ) : (
            <ToggleRow title={t("Show names in suggestions")} value={previews} onChange={(v) => void saveSettings({ autofillPreviews: v }).then(writeIndexNow)} />
          )}
        </Section>
      ) : null}
      {status && !status.secureLockScreen && !ios ? <Banner kind="warning" text={t("Set a screen lock (PIN, pattern or password) on this device: autofill keys are protected by it.")} /> : null}
      <Section title={t("Status")}>
        <Row title={ios ? t("AutoFill extension") : t("Autofill service")} value={status ? (status.enabled ? t("On") : t("Off")) : "…"} chevron={false} />
        {!ios ? <Row title={t("Passkey provider (Credential Manager)")} value={status ? (status.passkeyProvider ? t("Available") : t("Needs Android 14+")) : "…"} chevron={false} /> : null}
        <Row title={t("System version")} value={status?.osVersion ?? ""} chevron={false} />
        {report ? <Row title={t("Suggestions registered")} subtitle={report} numberOfLines={3} chevron={false} /> : null}
      </Section>
      <Section title={t("Set up")}>
        {ios ? (
          <>
            <Row title={t("1. Open Settings → General → AutoFill & Passwords")} numberOfLines={2} chevron={false} />
            <Row title={t("2. Turn on OpenPassword under “AutoFill From”")} numberOfLines={2} chevron={false} />
            <Row title={t("3. Passkeys and verification codes work from the same switch")} numberOfLines={2} chevron={false} />
          </>
        ) : (
          <>
            <Row title={t("1. Choose OpenPassword as your autofill service")} numberOfLines={2} chevron={false} />
            <Row title={t("2. For passkeys: Settings → Passwords, passkeys & accounts → turn on OpenPassword")} numberOfLines={3} chevron={false} />
            <Row title={t("3. Chrome: Settings → Autofill services → Autofill using another service")} numberOfLines={3} chevron={false} />
          </>
        )}
      </Section>
      <Button title={ios ? t("Open AutoFill Settings") : t("Choose Autofill Service")} icon={I.settings} onPress={() => void openAutofillSettings()} style={{ margin: 16 }} />
      <Text style={{ color: c.secondary, fontSize: 13, marginHorizontal: 24, lineHeight: 18 }}>
        {ios
          ? t("iOS 26.2+ can also ask OpenPassword to save a password you typed and to suggest new passwords. New passkeys and saved passwords are added to your vault the next time you open OpenPassword.")
          : t("When you sign in somewhere new, Android offers “Save to OpenPassword”. Cards and addresses can be filled and saved too.")}
      </Text>
    </Screen>
  );
}
