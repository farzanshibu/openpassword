import { router } from "expo-router";
import { Text, View } from "react-native";
import { WATCHTOWER_META, t, tn } from "@openpassword/core";
import { KINDS, useReport } from "@/lib/watchtower";
import { Row, Screen, Section } from "@/ui/kit";
import { useColors } from "@/ui/theme";

export default function Watchtower() {
  const c = useColors();
  const report = useReport();
  const color = report.score >= 800 ? c.success : report.score >= 500 ? c.warning : c.danger;
  return (
    <Screen testID="watchtower">
      <View style={{ alignItems: "center", marginTop: 12 }}>
        <View style={{ width: 150, height: 150, borderRadius: 75, borderWidth: 10, borderColor: color, alignItems: "center", justifyContent: "center" }}>
          <Text style={{ color: c.text, fontSize: 40, fontWeight: "800" }}>{report.score}</Text>
          <Text style={{ color: c.secondary, fontSize: 13 }}>{t("of 1000")}</Text>
        </View>
        <Text style={{ color, fontSize: 20, fontWeight: "700", marginTop: 12 }}>{t(report.label)}</Text>
        <Text style={{ color: c.secondary, fontSize: 13, marginTop: 4 }}>{tn("{count} passwords checked", "{count} passwords checked", report.passwordCount)}</Text>
      </View>
      <Section title={t("Breakdown")}>
        <Row title={t("Password strength")} value={`${report.breakdown.strength}%`} chevron={false} />
        <Row title={t("Website security")} value={`${report.breakdown.security}%`} chevron={false} />
        <Row title={t("Maintenance")} value={`${report.breakdown.maintenance}%`} chevron={false} />
      </Section>
      <Section title={t("Alerts")} footer={t("Breach reports come from your server. Checking passwords against known data breaches is available in the web app.")}>
        {KINDS.map((k) => (
          <Row
            key={k}
            title={t(WATCHTOWER_META[k].title)}
            subtitle={t(WATCHTOWER_META[k].description)}
            value={String(report.alerts[k].length)}
            onPress={report.alerts[k].length ? () => router.push({ pathname: "/watchtower/[kind]", params: { kind: k } }) : undefined}
            chevron={report.alerts[k].length > 0}
          />
        ))}
      </Section>
    </Screen>
  );
}
