import { Stack, router } from "expo-router";
import { useEffect, useMemo, useState } from "react";
import { Alert, Text } from "react-native";
import { getOtpField, hostname, itemState, matchesQuery, newId, newItem, parseOtp, primaryUrl, t, type Field, type Item } from "@openpassword/core";
import { clearCode, openEditorWithDraft, pendingCode } from "@/lib/editor-bridge";
import { canEdit, creatableVaults, defaultVault, updateItem, UserError, useVault } from "@/lib/vault";
import { ItemRow } from "@/components/item-row";
import { Button, Field as Input, Empty, I, Row, Screen, Section, useToast } from "@/ui/kit";
import { useColors } from "@/ui/theme";

/** Saves a one-time password from a link or QR code: into a login the person picks, or a new one. */
export default function AddCode() {
  const c = useColors();
  const toast = useToast();
  const [otp] = useState(pendingCode);
  const itemsMap = useVault((s) => s.items);
  const offline = useVault((s) => s.offline);
  const [q, setQ] = useState("");
  const [busy, setBusy] = useState(false);
  useEffect(() => clearCode, []);
  const params = useMemo(() => (otp ? parseOtp(otp) : null), [otp]);
  const issuer = params?.issuer ?? "";
  const account = params?.account ?? "";

  // the logins that look like the code's site first
  const logins = useMemo(() => {
    const word = issuer.toLowerCase().replace(/[^\p{L}\p{N}]/gu, "");
    const fits = (i: Item) => {
      if (!word) return 0;
      const site = `${i.title} ${hostname(primaryUrl(i))}`.toLowerCase().replace(/[^\p{L}\p{N}]/gu, "");
      return (site.includes(word) ? 2 : 0) + (account && matchesQuery(i, `"${account.replace(/"/g, "")}"`) ? 1 : 0);
    };
    return Object.values(itemsMap)
      .filter((i) => i.category === "LOGIN" && itemState(i) === "active" && !i.template && canEdit(i.vaultId) && matchesQuery(i, q))
      .map((item) => ({ item, fit: fits(item) }))
      .sort((a, b) => b.fit - a.fit || a.item.title.localeCompare(b.item.title));
  }, [itemsMap, q, issuer, account]);
  const suggested = q ? [] : logins.filter((l) => l.fit >= 2);
  const others = q ? logins : logins.filter((l) => l.fit < 2);

  if (!otp || !params) return <Empty icon={I.clock} title={t("No code to add")} />;

  async function save(item: Item) {
    setBusy(true);
    try {
      await updateItem(item.id, (cur) => {
        const existing = getOtpField(cur);
        if (existing) return { ...cur, sections: cur.sections.map((s) => ({ ...s, fields: s.fields.map((f) => (f.id === existing.id ? { ...f, value: otp! } : f)) })) };
        // an empty one-time password field is filled in, otherwise a new one is added
        const empty = cur.sections.flatMap((s) => s.fields).find((f) => f.type === "otp");
        if (empty) return { ...cur, sections: cur.sections.map((s) => ({ ...s, fields: s.fields.map((f) => (f.id === empty.id ? { ...f, value: otp! } : f)) })) };
        const field: Field = { id: newId(), type: "otp", label: "one-time password", value: otp! };
        return { ...cur, sections: cur.sections.map((s, i) => (i === 0 ? { ...s, fields: [...s.fields, field] } : s)) };
      });
      toast(t("One-time password added"));
      router.back();
      router.push({ pathname: "/item/[id]", params: { id: item.id } });
    } catch (e) {
      Alert.alert(t("Couldn't save"), e instanceof UserError ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  }

  function pick(item: Item) {
    if (busy) return;
    const title = item.title || t("Untitled");
    const replaces = !!getOtpField(item);
    Alert.alert(
      replaces ? t("Replace the one-time password?") : t("Add the code to “{title}”?", { title }),
      replaces ? t("“{title}” already has one. It's replaced by the new code; the old one stays in the item's history.", { title }) : undefined,
      [
        { text: t("Cancel"), style: "cancel" },
        { text: replaces ? t("Replace") : t("Add"), style: replaces ? "destructive" : "default", onPress: () => void save(item) },
      ],
    );
  }

  function createNew() {
    const vault = defaultVault();
    if (!vault) return;
    const item = newItem("LOGIN", vault.id);
    item.title = issuer;
    const user = item.sections[0].fields.find((f) => f.purpose === "USERNAME");
    if (user) user.value = account;
    item.sections[0].fields.push({ id: newId(), type: "otp", label: "one-time password", value: otp! });
    router.back();
    openEditorWithDraft(item);
  }

  const list = (rows: typeof logins) => rows.map(({ item }) => <ItemRow key={item.id} item={item} onPress={() => pick(item)} />);
  return (
    <Screen testID="add-code">
      <Stack.Screen options={{ headerLeft: () => <Button title={t("Cancel")} kind="plain" onPress={() => router.back()} style={{ paddingVertical: 4, paddingHorizontal: 4 }} /> }} />
      <Text style={{ color: c.secondary, fontSize: 14, marginHorizontal: 24, marginTop: 12 }}>
        {[issuer, account].filter(Boolean).join(" · ") || t("One-time password")}
        {"\n"}
        {offline ? t("You're offline: codes can be added when OpenPassword reaches your server again.") : t("Choose the login this code belongs to, or make a new one.")}
      </Text>
      {offline ? null : (
        <>
          {creatableVaults().length ? (
            <Section>
              <Row icon={I.add} title={t("New Login")} onPress={createNew} testID="add-code-new" />
            </Section>
          ) : null}
          {suggested.length ? <Section title={t("Suggested")}>{list(suggested)}</Section> : null}
          <Section title={t("Logins")} style={{ marginBottom: 0 }}>
            <Input value={q} onChangeText={setQ} placeholder={t("Search logins")} autoCapitalize="none" style={{ margin: 10, marginBottom: 0 }} />
            {list(others.slice(0, 100))}
          </Section>
        </>
      )}
    </Screen>
  );
}
