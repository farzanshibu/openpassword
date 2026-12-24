/** Where the phone is, only when something needs it: kept in the asking screen's memory, never stored or sent. */
import { useFocusEffect } from "expo-router";
import { useCallback, useMemo, useState } from "react";
import { Alert, Linking, Platform } from "react-native";
import { nearbyItems, t } from "@openpassword/core";
import Native from "../../modules/opw-system";
import { useVault } from "./vault";

export const canLocate = () => !!Native;

/** Asks for access the first time; null (after saying why) when there's no position. */
export async function currentPosition(): Promise<{ lat: number; lng: number } | null> {
  if (!Native) return null;
  if ((await Native.requestLocation()) !== "granted") {
    Alert.alert(t("Location access is off"), t("Allow it for OpenPassword in the device's settings to use your position."), [
      { text: t("Cancel"), style: "cancel" },
      { text: t("Open Settings"), onPress: () => void Linking.openSettings() },
    ]);
    return null;
  }
  try {
    return await Native.position();
  } catch {
    Alert.alert(t("Couldn't find your position"), t("Check that location services are on and try again."));
    return null;
  }
}

/** Items saved within 500 m of here, while the setting is on; looked up when the screen appears. Never asks for access. */
export function useNearby() {
  const on = useVault((s) => s.settings.nearby);
  const items = useVault((s) => s.items);
  const [here, setHere] = useState<{ lat: number; lng: number } | null>(null);
  const useful = on && Object.values(items).some((i) => i.locations?.length);
  useFocusEffect(
    useCallback(() => {
      if (!useful || !Native) return;
      let live = true;
      void (async () => {
        if ((await Native.locationPermission()) !== "granted") return;
        const p = await Native.position().catch(() => null);
        if (live && p) setHere(p);
      })();
      return () => {
        live = false;
        setHere(null);
      };
    }, [useful]),
  );
  return useMemo(() => (useful && here ? nearbyItems(Object.values(items), here) : []), [useful, here, items]);
}

/** The system's maps app, at the coordinates only: the place's name and the item stay here. */
export function openInMaps(p: { lat: number; lng: number }) {
  const at = `${p.lat},${p.lng}`;
  void Linking.openURL(Platform.OS === "ios" ? `maps://?ll=${at}&q=${at}` : `geo:${at}?q=${at}`).catch(() => Alert.alert(t("No maps app found")));
}
