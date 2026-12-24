import { Stack, router, useLocalSearchParams } from "expo-router";
import { useEffect, useMemo } from "react";
import { Pressable, Text, View } from "react-native";
import { CATEGORY_MAP, PICKER_ORDER, activeTemplates, t } from "@openpassword/core";
import { scanCode } from "@/lib/editor-bridge";
import { creatableVaults, useVault } from "@/lib/vault";
import { CategoryIcon, Empty, I, Row, Screen, Section } from "@/ui/kit";
import { useColors } from "@/ui/theme";

export default function NewItem() {
  const c = useColors();
  const { category, template } = useLocalSearchParams<{ category?: string; template?: string }>();
  useEffect(() => {
    if (category && category in CATEGORY_MAP) router.replace({ pathname: "/edit", params: { category } });
  }, [category]);
  const featured = PICKER_ORDER.filter((id) => CATEGORY_MAP[id].featured);
  const rest = PICKER_ORDER.filter((id) => !CATEGORY_MAP[id].featured);
  const open = (id: string) => router.replace({ pathname: "/edit", params: { category: id, ...(template === "new" ? { template } : {}) } });
  const items = useVault((s) => s.items);
  const templates = useMemo(() => (template === "new" ? [] : activeTemplates(Object.values(items))), [items, template]);
  const vaults = useVault((s) => s.vaults);
  if (vaults.length && !creatableVaults().length)
    return <Empty icon={I.lock} title={t("No vault to save to")} subtitle={t("None of your vaults lets you create items. Ask a vault manager for the Create items permission.")} />;
  return (
    <Screen>
      {template === "new" ? <Stack.Screen options={{ title: t("New Template") }} /> : null}
      {templates.length ? (
        <Section title={t("Templates")}>
          {templates.map((i) => (
            <Row
              key={i.id}
              testID={`new-template-${i.title}`}
              title={i.title || t("Untitled")}
              subtitle={vaults.length > 1 ? vaults.find((v) => v.id === i.vaultId)?.name : undefined}
              left={<View style={{ marginRight: 12 }}><CategoryIcon category={i.category} size={28} /></View>}
              onPress={() => router.replace({ pathname: "/edit", params: { template: i.id } })}
            />
          ))}
        </Section>
      ) : null}
      <View style={{ flexDirection: "row", flexWrap: "wrap", paddingHorizontal: 12, marginTop: 12 }}>
        {featured.map((id) => (
          <Pressable key={id} testID={`new-${id}`} accessibilityRole="button" accessibilityLabel={t(CATEGORY_MAP[id].name)} onPress={() => open(id)} style={({ pressed }) => ({ width: "33.33%", padding: 4, opacity: pressed ? 0.6 : 1 })}>
            <View style={{ backgroundColor: c.card, borderRadius: 14, alignItems: "center", paddingVertical: 16 }}>
              <CategoryIcon category={id} size={40} />
              <Text numberOfLines={2} style={{ color: c.text, marginTop: 8, fontSize: 13, fontWeight: "500", textAlign: "center", paddingHorizontal: 4 }}>{t(CATEGORY_MAP[id].name)}</Text>
            </View>
          </Pressable>
        ))}
      </View>
      {template === "new" ? null : <Section>
        <Row testID="new-scan-code" icon={I.qr} title={t("Scan a One-Time Password")} subtitle={t("The QR code a site shows for two-factor authentication")} onPress={() => { router.back(); scanCode(null); }} />
      </Section>}
      <Section title={t("More Categories")}>
        {rest.map((id) => (
          <Row key={id} testID={`new-${id}`} title={t(CATEGORY_MAP[id].name)} left={<View style={{ marginRight: 12 }}><CategoryIcon category={id} size={28} /></View>} onPress={() => open(id)} />
        ))}
      </Section>
    </Screen>
  );
}
