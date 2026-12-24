import { router } from "expo-router";
import { useCallback, useEffect, useState } from "react";
import { Alert, Platform } from "react-native";
import { itemState, t } from "@openpassword/core";
import type { WatchStatus } from "../../../../modules/opw-system";
import { lastWatchError, onWatchChange, setWatch, watchStatus } from "@/lib/system-hooks";
import { useVault } from "@/lib/vault";
import { ItemRow } from "@/components/item-row";
import { Banner, Row, Screen, Section, ToggleRow } from "@/ui/kit";

export default function WatchSettings() {
  const on = useVault((s) => s.settings.watch);
  const marked = useVault((s) => s.local.watchItems);
  const items = useVault((s) => s.items);
  const [status, setStatus] = useState<WatchStatus | null>(null);
  const refresh = useCallback(() => void watchStatus().then(setStatus), []);
  useEffect(() => {
    refresh();
    const sub = onWatchChange(refresh);
    return () => sub?.remove();
  }, [refresh]);
  const shown = marked.map((id) => items[id]).filter((i) => i && itemState(i) === "active");
  const error = lastWatchError();
  const ios = Platform.OS === "ios";
  return (
    <Screen testID="watch-settings">
      <Section
        footer={
          ios
            ? t("Items you mark with “Show on Apple Watch” are copied to your watch, so you can see them without your iPhone. The copy is encrypted with a key that only your watch has, which can be used only while the watch is unlocked and has a passcode. It's deleted when you sign out, switch accounts, turn on Travel Mode for its vault, or turn this off — as soon as the watch is in reach.")
            : t("Items you mark with “Show on Watch” are copied to your watch, so you can see them without your phone. The copy is encrypted with a key that only your watch has, which can be used only while the watch is unlocked and has a screen lock. It's deleted when you sign out, switch accounts, turn on Travel Mode for its vault, or turn this off — as soon as the watch is in reach.")
        }
      >
        <ToggleRow title={ios ? t("Use OpenPassword on Apple Watch") : t("Use OpenPassword on your watch")} value={on} onChange={(v) => void setWatch(v).catch((e) => Alert.alert(t("Couldn't change the setting"), String(e)))} />
      </Section>
      {error ? <Banner kind="danger" text={error === "tooLarge" ? t("These items are too large for the watch. Show fewer of them there.") : t("The watch didn't get the latest items. OpenPassword tries again after the next change.")} /> : null}
      {on ? (
        <Section title={t("Status")}>
          <Row title={t("Watch paired")} value={status ? (status.paired ? t("Yes") : t("No")) : "…"} chevron={false} />
          <Row title={t("OpenPassword on the watch")} value={status ? (status.ready ? t("Ready") : status.installed ? t("Open it once") : t("Not installed")) : "…"} chevron={false} />
        </Section>
      ) : null}
      {on ? (
        <Section title={t("On the watch")} footer={t("Open an item and turn on the switch at the end to add it.")}>
          {shown.length ? shown.map((i) => <ItemRow key={i.id} item={i} />) : <Row title={t("Choose Items")} onPress={() => router.push({ pathname: "/items", params: { filter: "all" } })} />}
        </Section>
      ) : null}
    </Screen>
  );
}
