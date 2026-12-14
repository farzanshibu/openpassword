import Constants from "expo-constants";
import { router } from "expo-router";
import { Platform } from "react-native";
import { useVault } from "@/lib/vault";
import { Row, Screen, Section } from "@/ui/kit";
import { Logo } from "@/ui/logo";
import { t } from "@openpassword/core";

export default function About() {
  const server = useVault((s) => s.accounts.find((a) => a.id === s.settings.currentAccountId)?.serverUrl);
  return (
    <Screen>
      <Section style={{ alignItems: "center" }}>
        <Row title="" left={<Logo size={56} />} chevron={false} />
      </Section>
      <Section>
        <Row title={t("Version")} value={`${Constants.expoConfig?.version ?? "0.1.0"} (${Platform.OS})`} chevron={false} />
        <Row title={t("Server")} value={server ?? ""} chevron={false} />
        <Row title={t("Encryption")} subtitle="AES-256-GCM · X-Wing (X25519 + ML-KEM-768) · PBKDF2-SHA256 (650,000) + Secret Key · SRP-6a" numberOfLines={2} chevron={false} />
      </Section>
      <Section footer={t("Checks that this device's native WebCrypto produces exactly what the server and web app expect.")}>
        <Row title={t("Crypto Self-Test")} onPress={() => router.push("/settings/selftest")} />
      </Section>
    </Screen>
  );
}
