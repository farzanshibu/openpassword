import { CameraView, scanFromURLAsync, useCameraPermissions } from "expo-camera";
import * as ImagePicker from "expo-image-picker";
import { router } from "expo-router";
import { useRef, useState } from "react";
import { Text, View } from "react-native";
import { useSafeAreaInsets } from "react-native-safe-area-context";
import { parseSetupCode, type SetupCode, t } from "@openpassword/core";
import { Button, I, IconButton } from "@/ui/kit";

/** Scans the "Set up another device" QR code (camera, or a screenshot from the photo library). */
export default function Scan() {
  const insets = useSafeAreaInsets();
  const [perm, requestPerm] = useCameraPermissions();
  const [error, setError] = useState<string | null>(null);
  const done = useRef(false);

  function accept(code: SetupCode) {
    if (done.current) return;
    done.current = true;
    router.dismiss();
    router.push({ pathname: "/sign-in", params: { server: code.server, email: code.email, key: code.secretKey } });
  }

  function onText(text: string) {
    const code = parseSetupCode(text);
    if (code) accept(code);
    else setError(t("That QR code isn't an OpenPassword setup code."));
  }

  async function fromPhoto() {
    setError(null);
    const r = await ImagePicker.launchImageLibraryAsync({ mediaTypes: ["images"], quality: 1 });
    if (r.canceled || !r.assets[0]) return;
    const found = await scanFromURLAsync(r.assets[0].uri, ["qr"]).catch(() => []);
    if (!found.length) setError(t("No QR code found in that image."));
    else onText(found[0].data);
  }

  return (
    <View style={{ flex: 1, backgroundColor: "#000" }}>
      {perm?.granted ? (
        <CameraView style={{ flex: 1 }} facing="back" barcodeScannerSettings={{ barcodeTypes: ["qr"] }} onBarcodeScanned={(r) => onText(r.data)} />
      ) : (
        <View style={{ flex: 1, alignItems: "center", justifyContent: "center", padding: 32 }}>
          <Text style={{ color: "#fff", fontSize: 17, textAlign: "center", marginBottom: 20 }}>
            {t("OpenPassword needs the camera to scan the setup code shown on your other device.")}
          </Text>
          <Button title={t("Allow Camera")} onPress={() => void requestPerm()} />
        </View>
      )}
      <View style={{ position: "absolute", top: insets.top + 8, left: 12 }}>
        <IconButton icon={I.close} label={t("Close")} color="#fff" onPress={() => router.back()} />
      </View>
      <View style={{ position: "absolute", left: 0, right: 0, bottom: insets.bottom + 24, paddingHorizontal: 24 }}>
        <View style={{ alignSelf: "center", width: 240, height: 240, borderRadius: 24, borderWidth: 3, borderColor: "rgba(255,255,255,0.85)", marginBottom: 32, display: perm?.granted ? "flex" : "none" }} />
        <Text style={{ color: "#fff", textAlign: "center", fontSize: 15, marginBottom: 14 }}>
          {error ?? t("Point the camera at the setup code: Settings → Devices → Set up another device.")}
        </Text>
        <Button title={t("Scan from Photo")} kind="secondary" icon={I.qr} onPress={fromPhoto} testID="scan-photo" />
      </View>
    </View>
  );
}
