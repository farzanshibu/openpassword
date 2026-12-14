import { LOCALES, msg, t, type LocaleSetting } from "@openpassword/core";
import { writeIndexNow } from "@/lib/autofill";
import { saveSettings, useVault } from "@/lib/vault";
import { I, Icon, Row, Screen, Section } from "@/ui/kit";
import { useColors } from "@/ui/theme";

const OPTS: { id: LocaleSetting; label: string }[] = [{ id: "system", label: msg("Use System Setting") }, ...LOCALES.map((l) => ({ id: l.code, label: l.name }))];

export default function Language() {
  const c = useColors();
  const cur = useVault((s) => s.settings.language);
  // the autofill index holds a few translated titles ("Untitled"…): rewrite it
  const choose = (language: LocaleSetting) => void saveSettings({ language }).then(writeIndexNow);
  return (
    <Screen testID="language-settings">
      <Section footer={t("OpenPassword follows your device's language unless you choose one here. Autofill screens use it too.")}>
        {OPTS.map((o) => (
          // language names are shown in their own language
          <Row key={o.id} testID={`language-${o.id}`} title={o.id === "system" ? t(o.label) : o.label} chevron={false} onPress={() => choose(o.id)} right={cur === o.id ? <Icon name={I.check} color={c.accent} size={18} /> : null} />
        ))}
      </Section>
    </Screen>
  );
}
