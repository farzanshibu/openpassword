import { router, useLocalSearchParams } from "expo-router";
import { useState } from "react";
import { Alert, Share, Text, View } from "react-native";
import { copyText } from "@/lib/clipboard";
import { createShareLink, revokeShareLink, shareUrl, UserError, useVault } from "@/lib/vault";
import { Button, Field, I, Row, Screen, Section, ToggleRow, useToast } from "@/ui/kit";
import { useColors } from "@/ui/theme";
import { dateLocale } from "@/lib/i18n";
import { t, tn } from "@openpassword/core";

const DAYS = [1, 7, 14, 30];

export default function ShareItem() {
  const c = useColors();
  const toast = useToast();
  const { id } = useLocalSearchParams<{ id: string }>();
  const item = useVault((s) => s.items[id]);
  const policies = useVault((s) => s.policies);
  const [days, setDays] = useState(7);
  const [oneTime, setOneTime] = useState(false);
  const [emails, setEmails] = useState("");
  const [link, setLink] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [now] = useState(() => Date.now());
  if (!item) return null;
  const maxDays = policies.maxShareDays || 30;
  const existing = (item.shares ?? []).filter((s) => s.expiresAt > now);

  async function create() {
    setBusy(true);
    try {
      const url = await createShareLink(item, { expiresInDays: days, oneTime, emails: emails.split(/[,\s]+/).map((e) => e.trim().toLowerCase()).filter(Boolean) });
      setLink(url);
    } catch (e) {
      Alert.alert(t("Couldn't create the link"), e instanceof UserError ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  }

  if (!policies.allowItemSharing) return <Screen><Section><Row title={t("Your account doesn't allow sharing items.")} chevron={false} /></Section></Screen>;

  return (
    <Screen>
      <Text style={{ color: c.secondary, marginHorizontal: 20, marginTop: 12, fontSize: 14, lineHeight: 20 }}>
        {t("Anyone with the link can view a copy of “{title}”. The copy is encrypted with a key that’s only in the link; your server never sees it. Passkeys and attachments aren’t shared.", { title: item.title })}
      </Text>
      {link ? (
        <Section title={t("Link")}>
          <Row title={link} numberOfLines={3} chevron={false} />
          <Row icon={I.copy} title={t("Copy Link")} onPress={async () => { await copyText(link, false); toast(t("Copied link")); }} />
          <Row icon={I.share} title={t("Share…")} onPress={() => void Share.share({ message: link })} />
        </Section>
      ) : (
        <>
          <Section title={t("Link expires after")}>
            <View style={{ flexDirection: "row", padding: 10, gap: 8 }}>
              {DAYS.filter((d) => d <= maxDays).map((d) => (
                <Text key={d} onPress={() => setDays(d)} style={{ paddingHorizontal: 12, paddingVertical: 7, borderRadius: 14, overflow: "hidden", backgroundColor: days === d ? c.fill : c.accentSoft, color: days === d ? c.accentText : c.accent, fontWeight: "600" }}>
                  {tn("1 day", "{count} days", d)}
                </Text>
              ))}
            </View>
          </Section>
          <Section>
            <ToggleRow title={t("Only one view")} value={oneTime} onChange={setOneTime} />
          </Section>
          <View style={{ marginHorizontal: 16, marginTop: 20 }}>
            <Field label={t("Only these people (optional)")} value={emails} onChangeText={setEmails} placeholder="email@example.com, …" autoCapitalize="none" keyboardType="email-address" />
            <Button title={t("Create Link")} onPress={create} busy={busy} />
          </View>
        </>
      )}
      {existing.length ? (
        <Section title={t("Active Links")}>
          {existing.map((s) => (
            <Row
              key={s.id}
              icon={I.link}
              title={t("Expires {date}", { date: new Date(s.expiresAt).toLocaleDateString(dateLocale()) })}
              subtitle={s.oneTime ? t("One view") : s.emails.join(", ") || t("Anyone with the link")}
              onPress={async () => { await copyText(shareUrl(s), false); toast(t("Copied link")); }}
              onLongPress={() => Alert.alert(t("Revoke link?"), undefined, [{ text: t("Cancel"), style: "cancel" }, { text: t("Revoke"), style: "destructive", onPress: () => void revokeShareLink(item, s.id).catch((e) => Alert.alert(String(e))) }])}
            />
          ))}
        </Section>
      ) : null}
      <Button title={t("Done")} kind="plain" onPress={() => router.back()} style={{ marginTop: 16 }} />
    </Screen>
  );
}
