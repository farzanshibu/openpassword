import { useState } from "react";
import { Alert, Text, View } from "react-native";
import { setTravelMode, setVaultTravelSafe, UserError, useVault } from "@/lib/vault";
import { Banner, Button, Field, I, Screen, Section, ToggleRow } from "@/ui/kit";
import { useColors } from "@/ui/theme";
import { t, tn } from "@openpassword/core";

export default function Travel() {
  const c = useColors();
  const user = useVault((s) => s.user);
  const vaults = useVault((s) => s.vaults);
  const offline = useVault((s) => s.offline);
  const [askPassword, setAskPassword] = useState(false);
  const [password, setPassword] = useState("");
  const [otp, setOtp] = useState("");
  const [busy, setBusy] = useState(false);
  const on = !!user?.travelMode;
  const run = async (fn: () => Promise<void>) => {
    setBusy(true);
    try {
      await fn();
    } catch (e) {
      Alert.alert(t("Couldn't change Travel Mode"), e instanceof UserError ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  };
  return (
    <Screen testID="travel-settings">
      {on ? (
        <Banner
          icon={I.plane}
          text={
            vaults.length === 0
              ? t("Travel Mode is on. No vaults are marked safe for travel, so none are on this device.")
              : tn("Travel Mode is on: only 1 vault marked safe for travel is on this device.", "Travel Mode is on: only {count} vaults marked safe for travel are on this device.", vaults.length)
          }
        />
      ) : null}
      <Section footer={t("With Travel Mode on, only vaults marked “Safe for travel” are on your devices; the others are removed until you turn it off. Turning it off needs your account password (and two-factor code), never Face ID or fingerprint alone.")}>
        <ToggleRow
          title={t("Travel Mode")}
          value={on}
          disabled={offline || busy}
          onChange={(v) => (v ? void run(() => setTravelMode(true)) : setAskPassword(true))}
        />
      </Section>
      {askPassword ? (
        <View style={{ marginHorizontal: 16, marginTop: 16 }}>
          <Text style={{ color: c.secondary, marginBottom: 8, fontSize: 14 }}>{user?.mfaEnabled ? t("Enter your account password and a two-factor code to bring your other vaults back.") : t("Enter your account password to bring your other vaults back.")}</Text>
          <Field
            testID="travel-password"
            value={password}
            onChangeText={setPassword}
            placeholder={t("Account password")}
            secureTextEntry
            textContentType="password"
          />
          {user?.mfaEnabled ? (
            <Field
              testID="travel-otp"
              value={otp}
              onChangeText={setOtp}
              placeholder={t("Two-factor code")}
              keyboardType="number-pad"
              textContentType="oneTimeCode"
            />
          ) : null}
          <Button
            title={t("Turn Off Travel Mode")}
            busy={busy}
            disabled={!password || (!!user?.mfaEnabled && !otp.trim())}
            onPress={() =>
              void run(async () => {
                await setTravelMode(false, password, otp);
                setPassword("");
                setOtp("");
                setAskPassword(false);
              })
            }
            testID="travel-off"
          />
        </View>
      ) : null}
      <Section
        title={t("Safe for travel")}
        footer={on && !vaults.length ? t("Turn Travel Mode off to change which vaults are safe for travel.") : t("Vaults you manage can be marked safe for travel.")}
      >
        {vaults.map((v) => (
          <ToggleRow
            key={v.id}
            title={v.name}
            value={v.travelSafe}
            disabled={offline || v.permission !== "manage" || busy}
            onChange={(safe) => void run(() => setVaultTravelSafe(v.id, safe))}
          />
        ))}
      </Section>
    </Screen>
  );
}
