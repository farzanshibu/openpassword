import { Stack, router, useLocalSearchParams } from "expo-router";
import { useEffect } from "react";
import { Alert, Linking, Platform, Text, View } from "react-native";
import { CATEGORY_MAP, hostname, isEmptyField, itemState, normalizeUrl, passwordHistory, signInMethods, t, wifiQrText } from "@openpassword/core";
import {
  archiveItem,
  can,
  canEdit,
  canShare,
  creatableVaults,
  deleteItemForever,
  noteOpened,
  reportUsage,
  restoreItem,
  saveLocal,
  toggleFavorite,
  trashItem,
  unarchiveItem,
  UserError,
  useVault,
} from "@/lib/vault";
import { copyText } from "@/lib/clipboard";
import { Block, FieldRow } from "@/components/fields";
import { ShareHistory } from "@/components/share-history";
import { openInMaps } from "@/lib/nearby";
import { syncWatch } from "@/lib/system-hooks";
import { Banner, Empty, I, IconButton, ItemIcon, ProviderBadge, Row, Screen, Section, ToggleRow, useToast } from "@/ui/kit";
import { useColors } from "@/ui/theme";
import { builtIn, dateLocale } from "@/lib/i18n";

export default function ItemDetail() {
  const c = useColors();
  const toast = useToast();
  const { id } = useLocalSearchParams<{ id: string }>();
  const item = useVault((s) => s.items[id]);
  const vault = useVault((s) => s.vaults.find((v) => v.id === item?.vaultId));
  const offline = useVault((s) => s.offline);
  const allItems = useVault((s) => s.items);
  const watch = useVault((s) => s.settings.watch);
  const watchItems = useVault((s) => s.local.watchItems);
  const onWatch = watchItems.includes(id);
  const vaultId = item?.vaultId;
  useEffect(() => {
    if (!vaultId) return;
    reportUsage({ id, vaultId }, "open");
    noteOpened(id);
  }, [id, vaultId]);
  if (!item) return <Empty icon={I.vault} title={t("Item not found")} subtitle={t("It may have been deleted on another device.")} />;
  // docs/vault-permissions.md: each action only when the vault grants it (the server refuses the rest anyway)
  const editable = canEdit(item.vaultId);
  const canArchive = editable && can(item.vaultId, "archive_items");
  const canDelete = editable && can(item.vaultId, "delete_items");
  const secrets = can(item.vaultId, "view_and_copy_passwords");
  const canHistory = secrets && can(item.vaultId, "view_item_history");
  const sharable = canShare(item.vaultId);
  const st = itemState(item);
  const canCreate = !offline && creatableVaults().length > 0;

  async function run(fn: () => Promise<unknown>, done?: string, back = false) {
    try {
      await fn();
      if (done) toast(done);
      if (back) router.back();
    } catch (e) {
      Alert.alert(t("Couldn't save"), e instanceof UserError ? e.message : String(e));
    }
  }

  const methods = signInMethods(item, allItems);
  const methodFields = new Set(methods.map((m) => m.fieldId));
  const sections = item.sections
    .map((s) => ({ ...s, fields: s.fields.filter((f) => !isEmptyField(f) && !methodFields.has(f.id)) }))
    .filter((s) => s.fields.length);
  const history = passwordHistory(item);

  return (
    <>
      <Stack.Screen
        options={{
          title: "",
          // no empty header button group when this vault doesn't let me change the item
          headerRight: !editable
            ? undefined
            : () => (
                <View style={{ flexDirection: "row" }}>
                  {editable && !item.template ? (
                    <IconButton
                      icon={item.favorite ? I.star : I.starOutline}
                      label={item.favorite ? t("Remove from Favorites") : t("Add to Favorites")}
                      color={item.favorite ? c.warning : c.accent}
                      onPress={() => run(() => toggleFavorite(item.id))}
                    />
                  ) : null}
                  {editable && st !== "trashed" ? (
                    <IconButton icon={I.edit} label={t("Edit")} onPress={() => router.push({ pathname: "/edit", params: { id: item.id } })} />
                  ) : null}
                </View>
              ),
        }}
      />
      <Screen testID="item-detail">
        <View style={{ alignItems: "center", marginTop: 8, marginHorizontal: 16 }}>
          <ItemIcon item={item} size={64} />
          <Text testID="item-title" style={{ color: c.text, fontSize: 24, fontWeight: "700", marginTop: 12, textAlign: "center" }}>
            {item.title || t("Untitled")}
          </Text>
          <Text style={{ color: c.secondary, fontSize: 14, marginTop: 4 }}>
            {t(CATEGORY_MAP[item.category].name)} · {vault?.name ?? t("Vault")}
          </Text>
        </View>
        {offline ? <Banner kind="warning" icon={I.offline} text={t("Offline: read-only.")} /> : null}
        {!offline && !secrets ? <Banner icon={I.lock} text={t("You can fill this item's passwords, but this vault doesn't let you view or copy them.")} /> : null}
        {item.template && st !== "trashed" ? <Banner icon={I.template} text={t("This is a template. New items made from it start with these fields and anything filled in here.")} /> : null}
        {st === "archived" ? <Banner text={t("This item is archived. It isn't suggested for autofill.")} icon={I.archive} /> : null}
        {st === "trashed" ? <Banner kind="warning" text={t("This item is in Recently Deleted.")} icon={I.trash} /> : null}

        {methods.length ? (
          <Section title={t("Sign In With")}>
            {methods.map((m) => (
              <Row
                key={m.fieldId}
                testID={`signin-${m.provider.id}`}
                left={
                  <View style={{ marginRight: 12 }}>
                    <ProviderBadge provider={m.provider} />
                  </View>
                }
                title={t("Sign in with {provider}", { provider: m.provider.name })}
                subtitle={m.account ?? (m.ref ? allItems[m.ref]?.title : undefined)}
                chevron={!!(m.ref && allItems[m.ref])}
                onPress={async () => {
                  if (m.ref && allItems[m.ref]) router.push({ pathname: "/item/[id]", params: { id: m.ref } });
                  else if (m.account) {
                    await copyText(m.account, false);
                    toast(t("Copied account"));
                  }
                }}
              />
            ))}
          </Section>
        ) : null}

        {sections.map((s) => (
          <Section key={s.id} title={s.title ? builtIn(s.title) : undefined}>
            {s.fields.map((f) => (
              <FieldRow key={f.id} field={f} item={item} secrets={secrets} />
            ))}
          </Section>
        ))}

        {item.template && !item.sections.every((s) => s.fields.every((f) => !isEmptyField(f))) ? (
          <Section title={t("Fields")}>
            <Text testID="template-fields" style={{ color: c.text, fontSize: 15, lineHeight: 22, padding: 14 }}>
              {item.sections.flatMap((s) => s.fields.filter(isEmptyField).map((f) => builtIn(f.label) || t("Untitled"))).join(" · ")}
            </Text>
          </Section>
        ) : null}

        {item.websites.some((w) => w.url) ? (
          <Section title={t("Websites")}>
            {item.websites
              .filter((w) => w.url)
              .map((w) => (
                <Block
                  key={w.id}
                  label={builtIn(w.label || "website")}
                  onPress={async () => {
                    await copyText(w.url, false);
                    toast(t("Copied website"));
                  }}
                  right={
                    /^https?:/.test(normalizeUrl(w.url)) ? (
                      <IconButton icon={I.open} label={t("Open {site}", { site: hostname(w.url) })} onPress={() => void Linking.openURL(normalizeUrl(w.url))} />
                    ) : null
                  }
                >
                  <Text style={{ color: c.accent, fontSize: 16 }} numberOfLines={1}>
                    {w.url}
                  </Text>
                  {w.autofill !== "default" ? (
                    <Text style={{ color: c.secondary, fontSize: 12 }}>{w.autofill === "never" ? t("Never autofill") : t("Autofill on this exact host only")}</Text>
                  ) : null}
                </Block>
              ))}
          </Section>
        ) : null}

        {item.notes ? (
          <Section title={t("Notes")}>
            <Block
              label={t("notes")}
              onPress={async () => {
                await copyText(item.notes, false);
                toast(t("Copied notes"));
              }}
            >
              <Text selectable style={{ color: c.text, fontSize: 16 }}>
                {item.notes}
              </Text>
            </Block>
          </Section>
        ) : null}

        {item.tags.length ? (
          <Section title={t("Tags")}>
            <View style={{ flexDirection: "row", flexWrap: "wrap", padding: 12, gap: 8 }}>
              {item.tags.map((tag) => (
                <Text
                  key={tag}
                  onPress={() => router.push({ pathname: "/items", params: { filter: `tag:${tag}` } })}
                  style={{
                    color: c.accent,
                    backgroundColor: c.accentSoft,
                    paddingHorizontal: 10,
                    paddingVertical: 5,
                    borderRadius: 12,
                    overflow: "hidden",
                    fontSize: 14,
                  }}
                >
                  {tag}
                </Text>
              ))}
            </View>
          </Section>
        ) : null}

        {history.length && canHistory ? (
          <Section title={t("Password History")}>
            {history.slice(0, 5).map((h, i) => (
              <Row
                key={i}
                title="••••••••"
                subtitle={new Date(h.changedAt).toLocaleString(dateLocale())}
                onPress={async () => {
                  await copyText(h.value);
                  toast(t("Copied old password"));
                }}
                chevron={false}
              />
            ))}
          </Section>
        ) : null}

        {item.locations?.length ? (
          <Section title={t("Locations")} footer={t("Opening a place gives its coordinates to your maps app.")}>
            {item.locations.map((p) => (
              <Row key={p.id} icon={I.place} title={p.name || t("Place")} subtitle={`${p.lat.toFixed(5)}, ${p.lng.toFixed(5)}`} chevron={false} right={<IconButton icon={I.open} label={t("Open {name} in Maps", { name: p.name || t("Place") })} size={20} onPress={() => openInMaps(p)} />} />
            ))}
          </Section>
        ) : null}

        <ShareHistory item={item} />

        {watch && st === "active" && !item.template ? (
          <Section footer={t("A copy of this item, with its passwords and codes, is kept encrypted on your watch.")}>
            <ToggleRow icon={I.watch} title={Platform.OS === "ios" ? t("Show on Apple Watch") : t("Show on Watch")} value={onWatch} onChange={(on) => void saveLocal({ watchItems: on ? [...watchItems, item.id] : watchItems.filter((x) => x !== item.id) }).then(syncWatch)} />
          </Section>
        ) : null}

        <Section>
          {item.template && st === "active" && canCreate ? <Row testID="use-template" icon={I.add} title={t("New Item from Template")} onPress={() => router.push({ pathname: "/edit", params: { template: item.id } })} /> : null}
          {secrets && wifiQrText(item) ? <Row icon={I.qrShow} title={t("Show QR Code to Join Wi-Fi")} onPress={() => router.push({ pathname: "/wifi-qr", params: { id: item.id } })} testID="wifi-qr-open" /> : null}
          {sharable && st === "active" && !item.template ? (
            <Row icon={I.share} title={t("Share…")} onPress={() => router.push({ pathname: "/share", params: { id: item.id } })} />
          ) : null}
          {!item.template && st !== "trashed" && !offline && can(item.vaultId, "create_items") ? (
            <Row testID="save-as-template" icon={I.template} title={t("Save as Template…")} onPress={() => router.push({ pathname: "/edit", params: { layoutOf: item.id } })} />
          ) : null}
          {/* "{verb}" (always empty) keeps this action apart from the noun "Archive", which other languages word differently */}
          {canArchive && st === "active" && !item.template ? <Row icon={I.archive} title={t("Archive{verb}", { verb: "" })} onPress={() => run(() => archiveItem(item.id), t("Archived"), true)} /> : null}
          {canArchive && st === "archived" ? (
            <Row icon={I.restore} title={t("Unarchive")} onPress={() => run(() => unarchiveItem(item.id), t("Moved out of Archive"))} />
          ) : null}
          {canDelete && st !== "trashed" ? (
            <Row
              icon={I.trash}
              title={t("Delete")}
              destructive
              onPress={() =>
                Alert.alert(t("Delete this item?"), t("It moves to Recently Deleted for 30 days."), [
                  { text: t("Cancel"), style: "cancel" },
                  { text: t("Delete"), style: "destructive", onPress: () => run(() => trashItem(item.id), t("Moved to Recently Deleted"), true) },
                ])
              }
            />
          ) : null}
          {canDelete && st === "trashed" ? <Row icon={I.restore} title={t("Restore")} onPress={() => run(() => restoreItem(item.id), t("Restored"))} /> : null}
          {canDelete && st === "trashed" ? (
            <Row
              icon={I.trash}
              title={t("Delete Permanently")}
              destructive
              onPress={() =>
                Alert.alert(t("Delete permanently?"), t("You can't undo this. Attachments and item history will be deleted too."), [
                  { text: t("Cancel"), style: "cancel" },
                  { text: t("Delete"), style: "destructive", onPress: () => run(() => deleteItemForever(item.id), t("Deleted"), true) },
                ])
              }
            />
          ) : null}
        </Section>
        <Text style={{ color: c.tertiary, fontSize: 12, textAlign: "center", marginTop: 16 }}>
          {t("Modified {date}", { date: new Date(item.updatedAt).toLocaleString(dateLocale()) })}
          {"\n"}
          {t("Created {date}", { date: new Date(item.createdAt).toLocaleString(dateLocale()) })}
        </Text>
      </Screen>
    </>
  );
}
