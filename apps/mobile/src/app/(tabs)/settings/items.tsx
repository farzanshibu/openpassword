import { Alert, Linking } from "react-native";
import { t, vaultCan } from "@openpassword/core";
import Native from "../../../../modules/opw-system";
import { currentPosition } from "@/lib/nearby";
import { setExpiryAlerts, setExpiryAlertTitles, setSpotlight } from "@/lib/system-hooks";
import { defaultVault, saveLocal, saveSettings, useVault } from "@/lib/vault";
import { Choices, Screen, Section, ToggleRow } from "@/ui/kit";

const failed = (e: unknown) => Alert.alert(t("Couldn't change the setting"), e instanceof Error ? e.message : String(e));

export default function ItemSettings() {
  const settings = useVault((s) => s.settings);
  const vaults = useVault((s) => s.vaults).filter((v) => vaultCan(v, "create_items"));
  const chosen = useVault((s) => s.local.defaultVault);
  const vault = vaults.find((v) => v.id === chosen) ?? defaultVault();

  async function toggleNearby(on: boolean) {
    if (on && !(await currentPosition())) return; // said why
    await saveSettings({ nearby: on });
  }
  async function toggleAlerts(on: boolean) {
    if (await setExpiryAlerts(on)) return;
    Alert.alert(t("Notifications are off"), t("Allow them for OpenPassword in the device's settings to get expiry reminders."), [
      { text: t("Cancel"), style: "cancel" },
      { text: t("Open Settings"), onPress: () => void Linking.openSettings() },
    ]);
  }

  return (
    <Screen testID="item-settings">
      {vaults.length > 1 && vault ? (
        <Section title={t("Default Vault")} footer={t("Where new items go on this device, also passwords and passkeys saved from other apps. You can choose another vault while adding an item.")}>
          <Choices label={t("Default vault")} options={vaults.map((v) => ({ value: v.id, label: v.name }))} value={vault.id} onChange={(id) => void saveLocal({ defaultVault: id }).catch(failed)} />
        </Section>
      ) : null}
      {Native?.spotlightSet ? (
        <Section
          title={t("Spotlight")}
          footer={t("Item titles and usernames leave OpenPassword's encrypted storage: iOS keeps them in its search index, which is only readable while your iPhone is unlocked. Passwords, notes and numbers are never included. Opening a result still needs OpenPassword to be unlocked. Turned off, or when you sign out, they're deleted.")}
        >
          <ToggleRow title={t("Find items with Spotlight")} value={settings.spotlight} onChange={(v) => void setSpotlight(v).catch(failed)} />
        </Section>
      ) : null}
      {Native ? (
        <Section title={t("Nearby")} footer={t("Home shows items with a location within 500 m. Your position is looked up only while Home is open; it isn't stored, and it isn't sent to your server or anyone else.")}>
          <ToggleRow title={t("Show nearby items")} value={settings.nearby} onChange={(v) => void toggleNearby(v).catch(failed)} />
        </Section>
      ) : null}
      {Native ? (
        <Section
          title={t("Expiry Reminders")}
          footer={
            settings.expiryAlerts
              ? settings.expiryAlertTitles
                ? t("Reminders name the item, also on the lock screen if notifications show there.")
                : t("Reminders only say that something expires. Tap one to see which item.")
              : t("A notification when a card, licence or other dated item is about to expire. They're made on this device; nothing is sent.")
          }
        >
          <ToggleRow title={t("Remind me before items expire")} value={settings.expiryAlerts} onChange={(v) => void toggleAlerts(v).catch(failed)} />
          {settings.expiryAlerts ? <ToggleRow title={t("Show item names in notifications")} value={settings.expiryAlertTitles} onChange={(v) => void setExpiryAlertTitles(v).catch(failed)} /> : null}
        </Section>
      ) : null}
    </Screen>
  );
}
