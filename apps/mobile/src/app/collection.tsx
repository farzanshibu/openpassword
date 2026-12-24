import { Stack, router, useLocalSearchParams } from "expo-router";
import { useState } from "react";
import { Alert, Pressable, View } from "react-native";
import { collectionIncludes, emptyCollection, setCollectionVault, t, type CollectionData } from "@openpassword/core";
import { deleteCollection, saveCollection, showCollection, UserError, useVault } from "@/lib/vault";
import { Button, Field, I, Row, Screen, Section, ToggleRow } from "@/ui/kit";
import { useColors } from "@/ui/theme";

const COLORS = ["#4f7cff", "#f76b15", "#e5484d", "#30a46c", "#8e4ec6", "#0797b9", "#e93d82", "#ad7f58"];

export default function EditCollection() {
  const c = useColors();
  const { id } = useLocalSearchParams<{ id?: string }>();
  const existing = useVault((s) => (id ? s.collections.find((x) => x.id === id) : undefined));
  const vaults = useVault((s) => s.vaults);
  // what was opened, with its version: a change made elsewhere meanwhile is refused, not overwritten
  const [opened] = useState(existing);
  const [draft, setDraft] = useState<CollectionData>(() => existing ?? emptyCollection());
  const [busy, setBusy] = useState(false);

  async function run(fn: () => Promise<void>) {
    setBusy(true);
    try {
      await fn();
    } catch (e) {
      Alert.alert(t("Couldn't save"), e instanceof UserError ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  }
  const save = () =>
    run(async () => {
      const saved = await saveCollection({ ...draft, name: draft.name.trim(), id: opened?.id, version: opened?.version });
      if (opened) return router.back();
      await showCollection(saved.id);
      router.dismissAll();
    });
  const remove = () =>
    Alert.alert(t("Delete “{name}”?", { name: draft.name }), t("Only the collection is deleted. Its vaults and their items stay as they are."), [
      { text: t("Cancel"), style: "cancel" },
      { text: t("Delete"), style: "destructive", onPress: () => void run(async () => { await deleteCollection(opened!.id); router.back(); }) },
    ]);
  const newVaults = (on: boolean) => {
    const ids = (want: boolean) => vaults.filter((v) => collectionIncludes(draft, v.id) === want).map((v) => v.id);
    setDraft(on ? { ...draft, includeNewVaults: true, excludedVaultIds: ids(false) } : { ...draft, includeNewVaults: false, vaultIds: ids(true), excludedVaultIds: [] });
  };

  return (
    <Screen testID="collection-editor">
      <Stack.Screen
        options={{
          title: opened ? t("Edit Collection") : t("New Collection"),
          headerLeft: () => <Button title={t("Cancel")} kind="plain" onPress={() => router.back()} style={{ paddingVertical: 4, paddingHorizontal: 4 }} />,
          headerRight: () => <Button title={t("Save")} kind="plain" busy={busy} disabled={!draft.name.trim()} onPress={save} testID="collection-save" style={{ paddingVertical: 4, paddingHorizontal: 4 }} />,
        }}
      />
      <View style={{ marginHorizontal: 16, marginTop: 16 }}>
        <Field testID="collection-name" label={t("Name")} value={draft.name} onChangeText={(name) => setDraft({ ...draft, name })} placeholder={t("Work, Family…")} maxLength={60} />
        <View accessibilityRole="radiogroup" accessibilityLabel={t("Color")} style={{ flexDirection: "row", flexWrap: "wrap", gap: 12 }}>
          {[...new Set([...COLORS, draft.color])].map((color, n) => (
            <Pressable
              key={color}
              accessibilityRole="radio"
              accessibilityLabel={t("Color {number}", { number: n + 1 })}
              accessibilityState={{ checked: draft.color === color }}
              hitSlop={6}
              onPress={() => setDraft({ ...draft, color })}
              style={{ width: 32, height: 32, borderRadius: 16, backgroundColor: color, borderWidth: draft.color === color ? 3 : 0, borderColor: c.text }}
            />
          ))}
        </View>
      </View>
      <Section title={t("Vaults")}>
        {vaults.map((v) => (
          <ToggleRow key={v.id} title={v.name} value={collectionIncludes(draft, v.id)} onChange={(on) => setDraft(setCollectionVault(draft, v.id, on))} />
        ))}
      </Section>
      <Section footer={t("Vaults you get access to later join this collection automatically.")}>
        <ToggleRow title={t("Include new vaults")} value={draft.includeNewVaults} onChange={newVaults} />
      </Section>
      {opened ? (
        <Section>
          <Row icon={I.trash} title={t("Delete Collection")} destructive onPress={remove} />
        </Section>
      ) : null}
    </Screen>
  );
}
