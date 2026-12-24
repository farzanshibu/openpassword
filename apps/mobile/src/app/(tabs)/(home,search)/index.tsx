import { Stack, router } from "expo-router";
import { useMemo, useState } from "react";
import { Pressable, RefreshControl, Text, View } from "react-native";
import { activeTemplates, buildTagTree, CATEGORIES, itemState, vaultCan, type Item, t, tn } from "@openpassword/core";
import { lock, shownCollection, shownItems, shownVaults, sync, useVault } from "@/lib/vault";
import { Avatar, Banner, CategoryIcon, I, Icon, IconButton, Row, Screen, Section, Tile } from "@/ui/kit";
import { useNearby } from "@/lib/nearby";
import { ItemRow } from "@/components/item-row";
import { CATEGORY_STYLE, useColors } from "@/ui/theme";
import { dateLocale } from "@/lib/i18n";

export default function Home() {
  const c = useColors();
  const itemsMap = useVault((s) => s.items);
  const allVaults = useVault((s) => s.vaults);
  const collections = useVault((s) => s.collections);
  const local = useVault((s) => s.local);
  // the chosen collection limits the vaults (and their items) shown here
  const collection = shownCollection({ collections, local });
  const vaults = useMemo(() => shownVaults({ vaults: allVaults, collections, local }), [allVaults, collections, local]);
  const account = useVault((s) => s.account);
  const user = useVault((s) => s.user);
  const offline = useVault((s) => s.offline);
  const syncError = useVault((s) => s.syncError);
  const travel = useVault((s) => s.travelMode);
  const lastSyncedAt = useVault((s) => s.lastSyncedAt);
  const [refreshing, setRefreshing] = useState(false);
  const near = useNearby();
  const nearby = collection ? near.filter((n) => vaults.some((v) => v.id === n.item.vaultId)) : near;
  const canCreate = !offline && allVaults.some((v) => vaultCan(v, "create_items"));

  const items = useMemo(() => shownItems(itemsMap, collection), [itemsMap, collection]);
  const active = useMemo(() => items.filter((i) => itemState(i) === "active" && !i.template), [items]);
  const templates = useMemo(() => activeTemplates(items).length, [items]);
  const favorites = useMemo(() => active.filter((i) => i.favorite).sort((a, b) => a.title.localeCompare(b.title)), [active]);
  const counts = useMemo(() => {
    const m = new Map<string, number>();
    for (const i of active) {
      m.set(i.category, (m.get(i.category) ?? 0) + 1);
      m.set("v:" + i.vaultId, (m.get("v:" + i.vaultId) ?? 0) + 1);
    }
    return m;
  }, [active]);
  const tags = useMemo(() => buildTagTree(active), [active]);
  const archived = items.filter((i: Item) => itemState(i) === "archived").length;
  const trashed = items.filter((i: Item) => itemState(i) === "trashed").length;

  async function refresh() {
    setRefreshing(true);
    await sync(true); // pull to refresh: a full sync, so anything missed by deltas comes back
    setRefreshing(false);
  }

  return (
    <>
      <Stack.Screen
        options={{
          headerLeft: () => <IconButton icon={I.lock} label={t("Lock")} onPress={() => lock(null)} />,
          headerRight: () => (canCreate ? <IconButton icon={I.add} label={t("New Item")} onPress={() => router.push("/new-item")} /> : null),
        }}
      />
      <Screen refreshControl={<RefreshControl refreshing={refreshing} onRefresh={refresh} />} testID="home">
        <Pressable
          accessibilityRole="button"
          accessibilityLabel={t("{name}, switch account", { name: user?.name || account?.name || t("Account") })}
          onPress={() => router.push("/settings/accounts")}
          style={({ pressed }) => ({
            flexDirection: "row",
            alignItems: "center",
            marginHorizontal: 16,
            marginTop: 4,
            paddingVertical: 6,
            opacity: pressed ? 0.6 : 1,
          })}
        >
          <Avatar name={user?.name ?? "?"} color={user?.avatarColor} size={36} />
          <View style={{ marginLeft: 12, flex: 1 }}>
            <Text style={{ color: c.text, fontWeight: "600", fontSize: 16 }} numberOfLines={1}>
              {user?.name || account?.name}
            </Text>
            <View
              style={{
                flexDirection: "row",
                alignItems: "center",
                marginTop: 2,
              }}
            >
              <View
                style={{
                  width: 7,
                  height: 7,
                  borderRadius: 4,
                  marginRight: 6,
                  backgroundColor: offline ? c.warning : syncError ? c.danger : c.success,
                }}
              />
              <Text style={{ color: c.secondary, fontSize: 13 }}>
                {user?.name && account?.name ? `${account.name} · ` : ""}
                {offline
                  ? t("Offline · read-only")
                  : lastSyncedAt
                    ? t("Synced {time}", { time: new Date(lastSyncedAt).toLocaleTimeString(dateLocale() ?? [], { hour: "2-digit", minute: "2-digit" }) })
                    : t("Syncing…")}
              </Text>
            </View>
          </View>
          <Icon name={I.chevron} size={13} color={c.tertiary} />
        </Pressable>
        {offline ? (
          <Banner
            kind="warning"
            icon={I.offline}
            text={t("You're offline. OpenPassword is showing the copy saved on this device; changes are turned off until it can reach your server.")}
            onPress={refresh}
          />
        ) : null}
        {syncError ? <Banner kind="warning" text={syncError} /> : null}
        {travel ? (
          <Banner
            icon={I.plane}
            text={
              allVaults.length
                ? t("Travel Mode is on: only vaults marked safe for travel are on this device.")
                : t("Travel Mode is on: no vaults are marked safe for travel, so none are on this device.")
            }
            onPress={() => router.push("/settings/travel")}
          />
        ) : null}

        {allVaults.length > 1 || collections.length ? (
          <Section>
            <Row
              testID="home-collection"
              title={collection ? collection.name || t("Untitled") : t("All Vaults")}
              left={
                <View style={{ marginRight: 12 }}>
                  <Tile icon={I.layers} color={collection?.color ?? "#3D4B5C"} />
                </View>
              }
              value={collection ? t("Collection") : undefined}
              onPress={() => router.push("/collections")}
            />
          </Section>
        ) : null}

        {nearby.length ? (
          <Section title={t("Nearby")}>
            {nearby.slice(0, 6).map(({ item, location, distance }) => (
              <ItemRow key={item.id} item={item} detail={[location.name, t("{count} m away", { count: Math.max(10, Math.round(distance / 10) * 10) })].filter(Boolean).join(" · ")} />
            ))}
          </Section>
        ) : null}

        {favorites.length ? (
          <Section title={t("Favorites")}>
            {favorites.slice(0, 6).map((i) => (
              <ItemRow key={i.id} item={i} />
            ))}
            {favorites.length > 6 ? (
              <Row
                title={tn("Show all {count}", "Show all {count}", favorites.length)}
                onPress={() =>
                  router.push({
                    pathname: "/items",
                    params: { filter: "favorites" },
                  })
                }
              />
            ) : null}
          </Section>
        ) : null}

        <Section title={t("Categories")}>
          <Row
            title={t("All Items")}
            left={
              <View style={{ marginRight: 12 }}>
                <Tile icon={I.allItems} color="#3D4B5C" />
              </View>
            }
            value={String(active.length)}
            onPress={() => router.push({ pathname: "/items", params: { filter: "all" } })}
            testID="home-all-items"
          />
          {CATEGORIES.filter((cat) => counts.get(cat.id)).map((cat) => (
            <Row
              key={cat.id}
              title={t(cat.plural)}
              left={
                <View style={{ marginRight: 12 }}>
                  <CategoryIcon category={cat.id} size={28} />
                </View>
              }
              value={String(counts.get(cat.id))}
              onPress={() =>
                router.push({
                  pathname: "/items",
                  params: { filter: `category:${cat.id}` },
                })
              }
              testID={`home-cat-${cat.id}`}
            />
          ))}
        </Section>

        {vaults.length ? (
          <Section title={t("Vaults")}>
            {vaults.map((v) => (
              <Row
                key={v.id}
                title={v.name}
                subtitle={
                  v.type === "personal"
                    ? t("Only you")
                    : [tn("1 person", "{count} people", v.memberCount), v.permission === "view" ? t("view only") : null].filter(Boolean).join(" · ")
                }
                left={
                  <View style={{ marginRight: 12 }}>
                    <Tile icon={v.type === "personal" ? I.vault : I.people} color={v.color || CATEGORY_STYLE.LOGIN.color} />
                  </View>
                }
                value={String(counts.get("v:" + v.id) ?? 0)}
                onPress={() =>
                  router.push({
                    pathname: "/items",
                    params: { filter: `vault:${v.id}` },
                  })
                }
              />
            ))}
          </Section>
        ) : null}

        {tags.length ? (
          <Section title={t("Tags")}>
            {tags
              .flatMap((tag) => [tag, ...tag.children])
              .map((tag) => (
                <Row
                  key={tag.path}
                  title={tag.path.includes("/") ? `  ${tag.path}` : tag.name}
                  left={
                    <View style={{ marginRight: 12 }}>
                      <Tile icon={I.tag} color="#8E8E96" />
                    </View>
                  }
                  value={String(tag.count)}
                  onPress={() =>
                    router.push({
                      pathname: "/items",
                      params: { filter: `tag:${tag.path}` },
                    })
                  }
                />
              ))}
          </Section>
        ) : null}

        <Section>
          {templates ? (
            <Row
              title={t("Templates")}
              testID="home-templates"
              left={
                <View style={{ marginRight: 12 }}>
                  <Tile icon={I.template} color="#3D4B5C" />
                </View>
              }
              value={String(templates)}
              onPress={() => router.push({ pathname: "/items", params: { filter: "templates" } })}
            />
          ) : null}
          <Row
            title={t("Archive")}
            left={
              <View style={{ marginRight: 12 }}>
                <Tile icon={I.archive} color="#5F6B7A" />
              </View>
            }
            value={String(archived)}
            onPress={() => router.push({ pathname: "/items", params: { filter: "archive" } })}
          />
          <Row
            title={t("Recently Deleted")}
            left={
              <View style={{ marginRight: 12 }}>
                <Tile icon={I.trash} color="#D92D20" />
              </View>
            }
            value={String(trashed)}
            onPress={() => router.push({ pathname: "/items", params: { filter: "trash" } })}
          />
        </Section>
      </Screen>
    </>
  );
}
