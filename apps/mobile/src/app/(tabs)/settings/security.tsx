import * as LocalAuthentication from "expo-local-authentication";
import { useEffect, useState } from "react";
import { Alert, Platform } from "react-native";
import { currentAccount, saveSettings, setBiometrics, UserError, useVault } from "@/lib/vault";
import { Choices, Row, Screen, Section, ToggleRow } from "@/ui/kit";
import { msg, t, tn } from "@openpassword/core";

const LOCK_OPTIONS = [1, 5, 10, 30, 60, 240, 0];
const CLIP_OPTIONS = [30, 90, 300, 0];
const PASSWORD_DAYS = [1, 7, 14, 30];
const label = (m: number) => (m === 0 ? t("Never") : m < 60 ? t("{count} min", { count: m }) : t("{count} h", { count: m / 60 }));

export default function Security() {
  const settings = useVault((s) => s.settings);
  const policy = useVault((s) => s.policies.autoLockMinutes);
  const accounts = useVault((s) => s.accounts);
  const acc = accounts.find((a) => a.id === settings.currentAccountId) ?? currentAccount();
  const [bioName, setBioName] = useState<string>(Platform.OS === "ios" ? "Face ID" : msg("Fingerprint"));
  const [hasBio, setHasBio] = useState(true);
  useEffect(() => {
    void LocalAuthentication.supportedAuthenticationTypesAsync().then((types) => {
      if (types.includes(LocalAuthentication.AuthenticationType.FACIAL_RECOGNITION)) setBioName(Platform.OS === "ios" ? "Face ID" : msg("Face Unlock"));
      else if (types.includes(LocalAuthentication.AuthenticationType.FINGERPRINT)) setBioName(Platform.OS === "ios" ? "Touch ID" : msg("Fingerprint"));
    });
    void LocalAuthentication.isEnrolledAsync().then(setHasBio);
  }, []);
  const method = t(bioName);
  async function toggleBio(on: boolean) {
    if (!acc) return;
    try {
      if (on) {
        const r = await LocalAuthentication.authenticateAsync({ promptMessage: t("Turn on {method} unlock", { method }), disableDeviceFallback: true });
        if (!r.success) return;
      }
      await setBiometrics(acc.id, on);
    } catch (e) {
      Alert.alert(t("Couldn't turn on {method}", { method }), e instanceof UserError ? e.message : String(e));
    }
  }
  // from reactive values (a call to autoLockMinutes() would be memoized by the React Compiler and go stale)
  const mine = settings.autoLockMinutes;
  const eff = !policy ? mine : mine === 0 ? policy : Math.min(mine, policy);
  return (
    <Screen>
      <Section footer={!hasBio ? t("Set up {method} in the device settings to use it here.", { method }) : Platform.OS === "ios" ? t("The account key is kept in the Keychain, protected by {method}. If the {method} enrolment changes, you'll need your password again.", { method }) : t("The account key is kept in the Android Keystore, protected by {method}. If the {method} enrolment changes, you'll need your password again.", { method })}>
        <ToggleRow title={t("Unlock with {method}", { method })} value={!!acc?.biometrics} onChange={toggleBio} disabled={!hasBio} />
      </Section>
      {acc?.biometrics ? (
        <Section title={t("Require Password")} footer={t("{method} unlock asks for your account password again after this many days.", { method })}>
          <Choices label={t("Require password")} options={PASSWORD_DAYS.map((d) => ({ value: d, label: d === 1 ? t("Every day") : tn("1 day", "{count} days", d) }))} value={settings.passwordEveryDays} onChange={(d) => void saveSettings({ passwordEveryDays: d })} />
        </Section>
      ) : null}
      <Section title={t("Auto-Lock")} footer={policy ? t("Your account's policy locks OpenPassword after at most {max}. Effective: {time}.", { max: label(policy), time: label(eff) }) : t("Locks after {time} without activity.", { time: label(eff) })}>
        <Choices label={t("Auto-lock")} options={LOCK_OPTIONS.map((m) => ({ value: m, label: label(m) }))} value={settings.autoLockMinutes} onChange={(m) => void saveSettings({ autoLockMinutes: m })} />
        <ToggleRow title={t("Lock when leaving the app")} value={settings.lockOnBackground} onChange={(v) => void saveSettings({ lockOnBackground: v })} />
      </Section>
      <Section title={t("Clear Clipboard")} footer={t("Copied passwords and codes are removed from the clipboard after this time. On iOS they also never sync to your other devices.")}>
        <Choices label={t("Clear clipboard")} options={CLIP_OPTIONS.map((x) => ({ value: x, label: x === 0 ? t("Never") : x < 60 ? t("{count} s", { count: x }) : t("{count} min", { count: x / 60 }) }))} value={settings.clipboardSeconds} onChange={(x) => void saveSettings({ clipboardSeconds: x })} />
      </Section>
      <Section footer={t("For when others can see your screen: lists show dots, and the text while you touch them.")}>
        <ToggleRow title={t("Hide usernames and card numbers")} value={settings.hideDetails} onChange={(v) => void saveSettings({ hideDetails: v })} />
      </Section>
      <Section>
        <Row title={t("Secret Key")} subtitle={t("Stored in this device's secure storage. It's in your Emergency Kit too.")} chevron={false} />
      </Section>
    </Screen>
  );
}
