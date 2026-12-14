import Slider from "@react-native-community/slider";
import { router } from "expo-router";
import { useEffect, useState } from "react";
import { Keyboard, Text, View } from "react-native";
import { DEFAULT_GENERATOR, estimateBits, generatePassword, recipeEntropy, strengthFromBits, STRENGTH_COLORS, type GeneratorMode, type GeneratorOptions, msg, t } from "@openpassword/core";
import { copyText } from "@/lib/clipboard";
import { clearGenerator, generatorCallback } from "@/lib/editor-bridge";
import { Button, I, IconButton, mono, Screen, Section, ToggleRow, useToast } from "@/ui/kit";
import { useColors } from "@/ui/theme";

const MODES: { id: GeneratorMode; label: string }[] = [
  { id: "random", label: msg("Random") },
  { id: "memorable", label: msg("Memorable") },
  { id: "pin", label: msg("PIN") },
];

export default function Generator() {
  const c = useColors();
  const toast = useToast();
  const [o, setO] = useState<GeneratorOptions>(DEFAULT_GENERATOR);
  const [pw, setPw] = useState(() => generatePassword(DEFAULT_GENERATOR));
  const target = generatorCallback();
  useEffect(() => {
    Keyboard.dismiss();
    return () => clearGenerator();
  }, []);
  const update = (patch: Partial<GeneratorOptions>) => {
    const next = { ...o, ...patch };
    if (patch.mode === "pin" && next.length > 12) next.length = 6;
    if (patch.mode === "random" && next.length < 8) next.length = 20;
    setO(next);
    setPw(generatePassword(next));
  };
  const strength = strengthFromBits(Math.min(recipeEntropy(o), Math.max(estimateBits(pw), recipeEntropy(o))));
  const [lenMin, lenMax] = o.mode === "pin" ? [3, 12] : [8, 64];
  return (
    <Screen>
      <View style={{ margin: 16, padding: 18, borderRadius: 14, backgroundColor: c.card }}>
        <Text testID="generated-password" selectable style={[{ color: c.text, fontSize: 22, textAlign: "center" }, mono]}>{pw}</Text>
        <View style={{ height: 4, borderRadius: 2, backgroundColor: c.separator, marginTop: 14 }}>
          <View style={{ width: `${strength.percent}%`, height: 4, borderRadius: 2, backgroundColor: STRENGTH_COLORS[strength.label] }} />
        </View>
        <Text style={{ color: c.secondary, textAlign: "center", marginTop: 6, fontSize: 13 }}>{t(strength.label)}</Text>
        <View style={{ flexDirection: "row", justifyContent: "center", marginTop: 8 }}>
          <IconButton icon={I.regenerate} label={t("Regenerate")} onPress={() => setPw(generatePassword(o))} />
          <IconButton icon={I.copy} label={t("Copy")} onPress={async () => { await copyText(pw); toast(t("Copied password")); }} />
        </View>
      </View>
      <View style={{ flexDirection: "row", marginHorizontal: 16, backgroundColor: c.card, borderRadius: 10, padding: 3 }}>
        {MODES.map((m) => (
          <Text key={m.id} onPress={() => update({ mode: m.id })} accessibilityRole="button" style={{ flex: 1, textAlign: "center", paddingVertical: 8, borderRadius: 8, overflow: "hidden", fontWeight: "600", color: o.mode === m.id ? c.accentText : c.text, backgroundColor: o.mode === m.id ? c.accent : "transparent" }}>
            {t(m.label)}
          </Text>
        ))}
      </View>
      <Section>
        <View style={{ padding: 14 }}>
          <Text style={{ color: c.text, fontSize: 16 }}>{o.mode === "memorable" ? t("Words: {count}", { count: o.words }) : t("Length: {count}", { count: o.length })}</Text>
          <Slider
            minimumValue={o.mode === "memorable" ? 3 : lenMin}
            maximumValue={o.mode === "memorable" ? 15 : lenMax}
            step={1}
            value={o.mode === "memorable" ? o.words : o.length}
            minimumTrackTintColor={c.accent}
            onValueChange={(v) => update(o.mode === "memorable" ? { words: v } : { length: v })}
          />
        </View>
        {o.mode === "random" ? <ToggleRow title={t("Numbers")} value={o.digits} onChange={(digits) => update({ digits })} /> : null}
        {o.mode === "random" ? <ToggleRow title={t("Symbols")} value={o.symbols} onChange={(symbols) => update({ symbols })} /> : null}
        {o.mode === "memorable" ? <ToggleRow title={t("Capitalize")} value={o.capitalize} onChange={(capitalize) => update({ capitalize })} /> : null}
        {o.mode === "memorable" ? <ToggleRow title={t("Full words")} value={o.fullWords} onChange={(fullWords) => update({ fullWords })} /> : null}
      </Section>
      {target ? (
        <View style={{ margin: 16 }}>
          <Button
            title={t("Use Password")}
            onPress={() => {
              target(pw);
              router.back();
            }}
            testID="generator-use"
          />
        </View>
      ) : null}
    </Screen>
  );
}
