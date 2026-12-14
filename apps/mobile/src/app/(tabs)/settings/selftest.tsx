import { useEffect, useState } from "react";
import { runSelfTest, type SelfTestResult } from "@/lib/selftest";
import { Empty, I, Icon, Row, Screen, Section } from "@/ui/kit";
import { useColors } from "@/ui/theme";
import { t } from "@openpassword/core";

export default function SelfTest() {
  const c = useColors();
  const [r, setR] = useState<SelfTestResult[] | null>(null);
  useEffect(() => {
    void runSelfTest().then(setR);
  }, []);
  if (!r) return <Empty title={t("Running…")} />;
  const ok = r.every((x) => x.ok);
  return (
    <Screen testID="selftest">
      <Section title={ok ? t("All {count} checks passed", { count: r.length }) : t("Some checks failed")}>
        {r.map((x) => (
          <Row key={x.name} title={x.name} subtitle={x.detail} value={`${x.ms} ms`} left={<Icon name={x.ok ? I.check : I.close} color={x.ok ? c.success : c.danger} size={18} style={{ marginRight: 12 }} />} numberOfLines={2} chevron={false} />
        ))}
      </Section>
    </Screen>
  );
}
