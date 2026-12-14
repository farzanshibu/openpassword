import { saveSettings, useVault, type Settings } from "@/lib/vault";
import { I, Icon, Row, Screen, Section } from "@/ui/kit";
import { useColors } from "@/ui/theme";
import { msg, t } from "@openpassword/core";

const OPTS: { id: Settings["appearance"]; label: string }[] = [
  { id: "system", label: msg("Use System Setting") },
  { id: "light", label: msg("Light") },
  { id: "dark", label: msg("Dark") },
];

export default function Appearance() {
  const c = useColors();
  const cur = useVault((s) => s.settings.appearance);
  return (
    <Screen>
      <Section title={t("Theme")}>
        {OPTS.map((o) => (
          <Row key={o.id} title={t(o.label)} chevron={false} onPress={() => void saveSettings({ appearance: o.id })} right={cur === o.id ? <Icon name={I.check} color={c.accent} size={18} /> : null} />
        ))}
      </Section>
    </Screen>
  );
}
