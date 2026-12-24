import { Stack, router } from "expo-router";
import { View } from "react-native";
import { collectionVaults, t, tn } from "@openpassword/core";
import { showCollection, shownCollection, useVault } from "@/lib/vault";
import { Button, I, Icon, IconButton, Row, Screen, Section, Tile } from "@/ui/kit";
import { useColors } from "@/ui/theme";

/** Which vaults the app shows: all of them, or one of my collections (kept end-to-end encrypted, on every device). */
export default function Collections() {
  const c = useColors();
  const vaults = useVault((s) => s.vaults);
  const collections = useVault((s) => s.collections);
  const local = useVault((s) => s.local);
  const offline = useVault((s) => s.offline);
  const shown = shownCollection({ collections, local });
  const choose = (id: string | null) => {
    void showCollection(id).catch(() => {});
    router.back();
  };
  const mark = (on: boolean) => (on ? <Icon name={I.check} size={18} color={c.accent} style={{ marginLeft: 8 }} /> : null);
  return (
    <Screen testID="collections">
      <Stack.Screen options={{ headerLeft: () => <Button title={t("Close")} kind="plain" onPress={() => router.back()} style={{ paddingVertical: 4, paddingHorizontal: 4 }} /> }} />
      <Section footer={t("Collections only change what the app shows. They're end-to-end encrypted and sync to your other devices; nobody else sees them.")}>
        <Row
          testID="collection-all"
          title={t("All Vaults")}
          left={<View style={{ marginRight: 12 }}><Tile icon={I.layers} color="#3D4B5C" /></View>}
          chevron={false}
          right={mark(!shown)}
          onPress={() => choose(null)}
        />
        {collections.map((col) => (
          <Row
            key={col.id}
            testID={`collection-${col.name}`}
            title={col.name || t("Untitled")}
            subtitle={tn("{count} vault", "{count} vaults", collectionVaults(col, vaults).length)}
            left={<View style={{ marginRight: 12 }}><Tile icon={I.layers} color={col.color} /></View>}
            chevron={false}
            right={
              <View style={{ flexDirection: "row", alignItems: "center" }}>
                {mark(shown?.id === col.id)}
                {offline ? null : <IconButton icon={I.edit} label={t("Edit {name}", { name: col.name || t("Untitled") })} size={20} onPress={() => router.push({ pathname: "/collection", params: { id: col.id } })} />}
              </View>
            }
            onPress={() => choose(col.id)}
          />
        ))}
      </Section>
      {offline ? null : (
        <Section>
          <Row testID="collection-new" icon={I.add} title={t("New Collection…")} onPress={() => router.push("/collection")} />
        </Section>
      )}
    </Screen>
  );
}
