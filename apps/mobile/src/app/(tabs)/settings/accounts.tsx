import { router } from "expo-router";
import { useEffect, useState } from "react";
import { Alert, View } from "react-native";
import { skipNextAutoBiometrics } from "@/lib/ui-flags";
import { lock, myKeyFingerprint, signOut, switchAccount, useVault } from "@/lib/vault";
import { Avatar, I, Icon, Row, Screen, Section } from "@/ui/kit";
import { useColors } from "@/ui/theme";
import { t } from "@openpassword/core";

export default function Accounts() {
  const c = useColors();
  const accounts = useVault((s) => s.accounts);
  const currentId = useVault((s) => s.settings.currentAccountId);
  const current = accounts.find((a) => a.id === currentId);
  const [fingerprint, setFingerprint] = useState<string | null>(null);
  useEffect(() => {
    void myKeyFingerprint().then(setFingerprint).catch(() => setFingerprint(null));
  }, [currentId]);
  const confirmSignOut = (a: (typeof accounts)[number]) =>
    Alert.alert(t("Sign out of {account}?", { account: a.accountName }), t("This removes the account, its offline copy and its autofill data from this device. You'll need your Secret Key to sign in again."), [
      { text: t("Cancel"), style: "cancel" },
      { text: t("Sign Out"), style: "destructive", onPress: () => void signOut(a.id) },
    ]);
  return (
    <Screen>
      <Section title={t("Accounts on this device")} footer={t("Each account unlocks separately. Switching locks the current account.")}>
        {accounts.map((a) => (
          <Row
            key={a.id}
            // a family or team account has the same name for everyone: lead with the person
            title={a.userName ? `${a.userName} · ${a.accountName}` : a.accountName}
            subtitle={`${a.email} · ${a.serverUrl.replace(/^https?:\/\//, "")}`}
            left={<View style={{ marginRight: 12 }}><Avatar name={a.userName || a.email} color={a.avatarColor} size={34} /></View>}
            right={a.id === currentId ? <Icon name={I.check} color={c.accent} size={18} /> : null}
            chevron={false}
            onPress={() => a.id !== currentId && void switchAccount(a.id)}
            onLongPress={() => confirmSignOut(a)}
          />
        ))}
      </Section>
      <Section>
        <Row
          icon={I.add}
          title={t("Add Another Account")}
          onPress={() => {
            skipNextAutoBiometrics();
            lock(null);
            setTimeout(() => router.push("/sign-in"), 300);
          }}
        />
      </Section>
      {fingerprint ? (
        <Section title={t("Your public key")} footer={t("People who share with you can check this fingerprint against the one they see for you.")}>
          <Row title={fingerprint} chevron={false} />
        </Section>
      ) : null}
      {current ? (
        <Section footer={t("Long-press any account to sign out of it.")}>
          <Row icon={I.signOut} title={t("Sign Out of {account}", { account: current.accountName })} destructive chevron={false} onPress={() => confirmSignOut(current)} />
        </Section>
      ) : null}
    </Screen>
  );
}
