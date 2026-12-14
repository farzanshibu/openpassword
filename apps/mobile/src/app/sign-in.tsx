import * as Clipboard from "expo-clipboard";
import { router, useLocalSearchParams } from "expo-router";
import { useState } from "react";
import { KeyboardAvoidingView, Text, View } from "react-native";
import { parseSetupCode, t } from "@openpassword/core";
import { signIn, UserError } from "@/lib/vault";
import { Banner, Button, Field, I, Screen } from "@/ui/kit";
import { useColors } from "@/ui/theme";

export default function SignIn() {
  const c = useColors();
  const p = useLocalSearchParams<{ server?: string; email?: string; key?: string }>();
  const [server, setServer] = useState(p.server ?? "");
  const [email, setEmail] = useState(p.email ?? "");
  const [secretKey, setSecretKey] = useState(p.key ?? "");
  const [password, setPassword] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const fromCode = !!(p.server && p.email && p.key);

  async function paste() {
    const text = await Clipboard.getStringAsync();
    const code = parseSetupCode(text);
    if (!code) {
      setError(t("The clipboard doesn't contain an OpenPassword setup code."));
      return;
    }
    setError(null);
    setServer(code.server);
    setEmail(code.email);
    setSecretKey(code.secretKey);
  }

  async function submit() {
    setBusy(true);
    setError(null);
    try {
      const r = await signIn({ serverUrl: server, email, secretKey, password });
      setPassword("");
      if (r.mfa) router.push("/two-factor");
    } catch (e) {
      setError(e instanceof UserError ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  }

  return (
    <KeyboardAvoidingView style={{ flex: 1 }} enabled={false /* Screen adjusts its insets for the keyboard */}>
      <Screen style={{ paddingHorizontal: 20 }}>
        {fromCode ? <Banner text={t("Setup code scanned. Enter your account password to finish signing in.")} icon={I.qr} /> : null}
        {error ? <Banner kind="danger" text={error} /> : null}
        <View style={{ flexDirection: "row", gap: 10, marginTop: 16, marginBottom: 8 }}>
          <Button title={t("Scan Code")} kind="secondary" icon={I.qr} onPress={() => router.push("/scan")} style={{ flex: 1 }} testID="signin-scan" />
          <Button title={t("Paste Code")} kind="secondary" icon={I.copy} onPress={paste} style={{ flex: 1 }} testID="signin-paste" />
        </View>
        <View style={{ marginTop: 16 }}>
          <Field label={t("Server")} testID="signin-server" value={server} onChangeText={setServer} placeholder="https://vault.example.com" autoCapitalize="none" keyboardType="url" textContentType="URL" />
          <Field label={t("Email")} testID="signin-email" value={email} onChangeText={setEmail} placeholder="you@example.com" autoCapitalize="none" keyboardType="email-address" textContentType="username" autoComplete="email" />
          <Field label={t("Secret Key")} testID="signin-secret-key" value={secretKey} onChangeText={setSecretKey} placeholder="K2-XXXXXX-XXXXXX-XXXXX-XXXXX-XXXXX-XXXXX" autoCapitalize="characters" mono />
          <Field label={t("Account Password")} testID="signin-password" value={password} onChangeText={setPassword} placeholder={t("Password")} secureTextEntry textContentType="password" autoComplete="current-password" autoFocus={fromCode} returnKeyType="go" onSubmitEditing={submit} />
        </View>
        <Button title={t("Sign In")} onPress={submit} busy={busy} disabled={!server || !email || !secretKey || !password} testID="signin-submit" />
        <Text style={{ color: c.secondary, fontSize: 13, marginTop: 16, lineHeight: 18 }}>
          {t("Your password and Secret Key never leave this device. OpenPassword proves you know them with SRP and decrypts your vaults locally.")}
        </Text>
      </Screen>
    </KeyboardAvoidingView>
  );
}
