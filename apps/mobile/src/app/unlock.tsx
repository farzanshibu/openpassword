import { router } from "expo-router";
import { useEffect, useRef, useState } from "react";
import { KeyboardAvoidingView, Platform, Pressable, Text, View } from "react-native";
import { useSafeAreaInsets } from "react-native-safe-area-context";
import { switchAccount, unlockWithBiometrics, unlockWithPassword, UserError, useVault } from "@/lib/vault";
import { Avatar, Banner, Button, Field, I, Icon } from "@/ui/kit";
import { takeSkipAutoBiometrics } from "@/lib/ui-flags";
import { Logo } from "@/ui/logo";
import { useColors } from "@/ui/theme";
import { t } from "@openpassword/core";

export default function Unlock() {
  const c = useColors();
  const insets = useSafeAreaInsets();
  const accounts = useVault((s) => s.accounts);
  const currentId = useVault((s) => s.settings.currentAccountId);
  const lockReason = useVault((s) => s.lockReason);
  const acc = accounts.find((a) => a.id === currentId) ?? null;
  const [password, setPassword] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [picker, setPicker] = useState(false);
  const autoTried = useRef<string | null>(null);
  const [skipAuto] = useState(takeSkipAutoBiometrics);

  const bioRunning = useRef(false);
  async function bio() {
    if (bioRunning.current) return; // one biometric prompt at a time
    bioRunning.current = true;
    setError(null);
    setBusy(true);
    try {
      await unlockWithBiometrics();
    } catch (e) {
      if (!(e instanceof UserError && e.code === "cancelled")) setError(e instanceof UserError ? e.message : String(e));
    } finally {
      bioRunning.current = false;
      setBusy(false);
    }
  }

  useEffect(() => {
    // offer biometrics right away (once per account)
    // ("Add Another Account" skips it: the sign-in screen opens on top)
    if (acc?.biometrics && !skipAuto && autoTried.current !== acc.id) {
      autoTried.current = acc.id;
      void bio();
    }
  }, [acc?.id, acc?.biometrics, skipAuto]);

  async function submit() {
    setError(null);
    setBusy(true);
    try {
      const r = await unlockWithPassword(password);
      setPassword("");
      if (r.mfa) router.push("/two-factor");
    } catch (e) {
      // the Secret Key was removed (device removed / Secret Key replaced): a full sign-in, server and email filled in
      if (e instanceof UserError && e.code === "no_secret_key" && acc) {
        router.push({ pathname: "/sign-in", params: { server: acc.serverUrl, email: acc.email } });
        return;
      }
      setError(e instanceof UserError ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  }

  if (!acc) return null;
  return (
    <KeyboardAvoidingView style={{ flex: 1, backgroundColor: c.bg }} behavior={Platform.OS === "ios" ? "padding" : undefined}>
      <View style={{ flex: 1, paddingTop: insets.top + 48, paddingHorizontal: 24, paddingBottom: insets.bottom + 16 }}>
        <Logo size={64} />
        <Pressable onPress={() => setPicker(!picker)} accessibilityRole="button" accessibilityLabel={t("Switch account")} style={{ flexDirection: "row", alignItems: "center", alignSelf: "center", marginTop: 28, padding: 10, borderRadius: 14, backgroundColor: c.card }}>
          <Avatar name={acc.userName || acc.email} color={acc.avatarColor} size={36} />
          <View style={{ marginLeft: 10, maxWidth: 230 }}>
            <Text numberOfLines={1} style={{ color: c.text, fontWeight: "600", fontSize: 15 }}>{acc.userName ? `${acc.userName} · ${acc.accountName}` : acc.accountName}</Text>
            <Text numberOfLines={1} style={{ color: c.secondary, fontSize: 13 }}>{acc.email}</Text>
          </View>
          <Icon name={I.chevron} size={12} color={c.tertiary} style={{ marginLeft: 10, transform: [{ rotate: picker ? "90deg" : "0deg" }] }} />
        </Pressable>
        {picker ? (
          <View style={{ backgroundColor: c.card, borderRadius: 14, marginTop: 10, overflow: "hidden" }}>
            {accounts
              .filter((a) => a.id !== acc.id)
              .map((a) => (
                <Pressable key={a.id} onPress={() => { setPicker(false); void switchAccount(a.id); }} style={{ flexDirection: "row", alignItems: "center", padding: 12 }}>
                  <Avatar name={a.userName || a.email} color={a.avatarColor} size={30} />
                  <Text numberOfLines={1} style={{ color: c.text, marginLeft: 10, flex: 1 }}>{a.userName || a.accountName} · {a.email}</Text>
                </Pressable>
              ))}
            <Pressable onPress={() => { setPicker(false); router.push("/sign-in"); }} style={{ flexDirection: "row", alignItems: "center", padding: 12 }}>
              <Icon name={I.add} color={c.accent} />
              <Text style={{ color: c.accent, marginLeft: 10, fontWeight: "600" }}>{t("Add another account")}</Text>
            </Pressable>
          </View>
        ) : null}
        {lockReason ? <Text style={{ color: c.secondary, textAlign: "center", marginTop: 16 }}>{lockReason}</Text> : null}
        {error ? <Banner kind="danger" text={error} /> : null}
        <View style={{ marginTop: 28 }}>
          <Field testID="unlock-password" value={password} onChangeText={setPassword} placeholder={t("Account password")} secureTextEntry textContentType="password" autoComplete="current-password" returnKeyType="go" onSubmitEditing={submit} />
          <Button title={t("Unlock")} onPress={submit} busy={busy && !!password} disabled={!password} testID="unlock-submit" />
          {acc.biometrics ? (
            <Button title={Platform.OS === "ios" ? t("Unlock with Face ID") : t("Unlock with Fingerprint")} kind="secondary" icon={I.faceid} onPress={bio} style={{ marginTop: 12 }} testID="unlock-bio" />
          ) : null}
        </View>
      </View>
    </KeyboardAvoidingView>
  );
}
