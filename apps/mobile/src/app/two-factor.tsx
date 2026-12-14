import { router } from "expo-router";
import * as WebBrowser from "expo-web-browser";
import { useEffect, useRef, useState } from "react";
import { Text } from "react-native";
import { cancelMfa, completeMfa, finishDuo, startDuo, UserError, useVault } from "@/lib/vault";
import { Banner, Button, Field, Screen } from "@/ui/kit";
import { useColors } from "@/ui/theme";
import { t } from "@openpassword/core";

export default function TwoFactor() {
  const c = useColors();
  const pending = useVault((s) => s.mfaPending);
  const [code, setCode] = useState("");
  const [recovery, setRecovery] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function submit() {
    setBusy(true);
    setError(null);
    try {
      await completeMfa(code);
    } catch (e) {
      setError(e instanceof UserError ? e.message : String(e));
      setCode("");
    } finally {
      setBusy(false);
    }
  }

  // Duo: open the prompt in the in-app browser and ask the server every two seconds until it's finished
  const duo = useVault((s) => s.mfaDuo);
  const attempt = useRef(0);
  const [waiting, setWaiting] = useState(false);
  useEffect(() => () => void attempt.current++, []);

  async function submitDuo() {
    const mine = ++attempt.current;
    setBusy(true);
    setError(null);
    try {
      const url = await startDuo();
      void WebBrowser.openBrowserAsync(url).catch(() => {});
      setWaiting(true);
      const until = Date.now() + 5 * 60_000;
      while (attempt.current === mine) {
        await new Promise((r) => setTimeout(r, 2000));
        if (attempt.current !== mine || (await finishDuo())) break;
        if (Date.now() > until) throw new UserError(t("The Duo prompt wasn't finished in time. Start again."), "mfa_expired");
      }
      // closes the in-app browser where the platform can (iOS)
      if (attempt.current === mine) void Promise.resolve(WebBrowser.dismissBrowser?.()).catch(() => {});
    } catch (e) {
      if (attempt.current === mine) setError(e instanceof UserError ? e.message : String(e));
    } finally {
      // "Open Duo again" starts a newer attempt, which owns the screen from then on
      if (attempt.current === mine) {
        setBusy(false);
        setWaiting(false);
      }
    }
  }

  if (duo) {
    return (
      <Screen style={{ paddingHorizontal: 20 }}>
        {!pending ? <Banner kind="warning" text={t("This sign-in attempt expired. Go back and sign in again.")} /> : null}
        {error ? <Banner kind="danger" text={error} /> : null}
        <Text style={{ color: c.text, fontSize: 16, lineHeight: 22, marginVertical: 20 }}>
          {waiting ? t("Waiting for you to approve in Duo…") : t("Your organisation uses Duo to confirm sign-ins.")}
        </Text>
        <Button title={waiting ? t("Open Duo again") : t("Continue with Duo")} onPress={submitDuo} busy={busy && !waiting} disabled={!pending} testID="mfa-duo" />
        <Button
          title={t("Cancel")}
          kind="plain"
          onPress={() => {
            attempt.current++;
            cancelMfa();
            router.back();
          }}
        />
      </Screen>
    );
  }

  return (
    <Screen style={{ paddingHorizontal: 20 }}>
      {!pending ? <Banner kind="warning" text={t("This sign-in attempt expired. Go back and sign in again.")} /> : null}
      {error ? <Banner kind="danger" text={error} /> : null}
      <Text style={{ color: c.text, fontSize: 16, lineHeight: 22, marginVertical: 20 }}>
        {recovery
          ? t("Enter one of the recovery codes you saved when you turned on two-factor authentication. Each code works once.")
          : t("Enter the 6-digit code from your authenticator app.")}
      </Text>
      <Field
        testID="mfa-code"
        value={code}
        onChangeText={setCode}
        placeholder={recovery ? "XXXXX-XXXXX" : "123 456"}
        keyboardType={recovery ? "default" : "number-pad"}
        autoCapitalize="characters"
        textContentType="oneTimeCode"
        autoComplete="one-time-code"
        autoFocus
        mono
        style={{ fontSize: 24, textAlign: "center", letterSpacing: 4 }}
        onSubmitEditing={submit}
      />
      <Button title={t("Verify")} onPress={submit} busy={busy} disabled={!pending || code.trim().length < 6} testID="mfa-submit" />
      <Button title={recovery ? t("Use authenticator code") : t("Use a recovery code")} kind="plain" onPress={() => setRecovery(!recovery)} style={{ marginTop: 8 }} />
      <Button
        title={t("Cancel")}
        kind="plain"
        onPress={() => {
          cancelMfa();
          router.back();
        }}
      />
    </Screen>
  );
}
