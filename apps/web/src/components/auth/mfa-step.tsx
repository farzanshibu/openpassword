"use client";
import { useEffect, useRef, useState } from "react";
import { KeyRound, ShieldCheck, Smartphone } from "lucide-react";
import type { MfaMethods, RequestOptionsJSON, SecondFactor } from "@openpassword/core";
import { Button, Input } from "@/components/ui";
import { DuoPending, FriendlyError } from "@/lib/vault";
import { openDuoWindow, pollDuo } from "@/lib/duo";
import { getAssertion, webauthnSupported } from "@/lib/webauthn";
import { t } from "@openpassword/core";
import { rich } from "@/lib/i18n-rich";

type Mode = "key" | "app" | "recovery" | "duo";

/**
 * Second sign-in step: a security key, a code from the authenticator app, or a two-factor recovery code. Accounts
 * with security keys start with the key (it can't be phished); the others are a click away. When the account requires
 * Duo, it's the only one: the prompt opens in another window and this step waits for it.
 */
export function MfaStep({
  onSubmit,
  onCancel,
  methods = { totp: true, securityKeys: 0 },
  securityKeyOptions,
  duoStart,
}: {
  onSubmit: (c: SecondFactor) => Promise<void>;
  onCancel: () => void;
  methods?: MfaMethods;
  securityKeyOptions?: () => Promise<RequestOptionsJSON>;
  duoStart?: () => Promise<{ url: string; duoTx: string }>;
}) {
  const keysUsable = methods.securityKeys > 0 && !!securityKeyOptions && webauthnSupported();
  const [mode, setMode] = useState<Mode>(methods.duo ? "duo" : keysUsable ? "key" : methods.totp || !methods.securityKeys ? "app" : "recovery");
  const [value, setValue] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const run = async (c: () => Promise<SecondFactor>) => {
    setBusy(true);
    setError(null);
    try {
      await onSubmit(await c());
    } catch (err) {
      setError(err instanceof FriendlyError || (err instanceof Error && err.name === "WebAuthnUserError") ? (err as Error).message : t("That didn't work. Try again."));
      setValue("");
    } finally {
      setBusy(false);
    }
  };
  const submitKey = () => run(async () => ({ webauthn: await getAssertion(await securityKeyOptions!()) }));
  const [duoUrl, setDuoUrl] = useState<string | null>(null);
  const waiting = useRef<AbortController | null>(null);
  useEffect(() => () => waiting.current?.abort(), []);
  const submitDuo = async () => {
    if (!duoStart) return;
    const popup = openDuoWindow();
    const controller = new AbortController();
    waiting.current?.abort();
    waiting.current = controller;
    setBusy(true);
    setError(null);
    try {
      const { url, duoTx } = await duoStart();
      setDuoUrl(url);
      popup.go(url);
      await pollDuo(async () => {
        try {
          await onSubmit({ duo: duoTx });
          return true;
        } catch (err) {
          if (err instanceof DuoPending) return false;
          throw err;
        }
      }, controller.signal);
    } catch (err) {
      if (!controller.signal.aborted) setError(err instanceof Error ? err.message : t("That didn't work. Try again."));
      setDuoUrl(null);
    } finally {
      popup.close();
      setBusy(false);
    }
  };
  const submit = (e: React.FormEvent) => {
    e.preventDefault();
    if (mode === "duo") return submitDuo();
    if (mode === "key") return submitKey();
    return run(async () => (mode === "recovery" ? { recoveryCode: value } : { code: value.replace(/\s/g, "") }));
  };
  const switchTo = (m: Mode) => (setMode(m), setValue(""), setError(null));
  const others: { mode: Mode; label: string }[] = methods.duo ? [] : [
    ...(keysUsable && mode !== "key" ? [{ mode: "key" as const, label: t("Use a security key") }] : []),
    ...(methods.totp && mode !== "app" ? [{ mode: "app" as const, label: t("Use authenticator app") }] : []),
    ...(mode !== "recovery" ? [{ mode: "recovery" as const, label: t("Use a recovery code") }] : []),
  ];

  return (
    <form onSubmit={submit} className="w-full">
      <div className="flex items-center gap-3">
        <span className="flex size-10 items-center justify-center rounded-xl bg-accent/15 text-link">{mode === "duo" ? <ShieldCheck size={20} /> : mode === "key" ? <KeyRound size={20} /> : <Smartphone size={20} />}</span>
        <div>
          <h2 className="text-[17px] font-semibold">{t("Two-factor authentication")}</h2>
          <p className="text-[13px] text-fg2">
            {mode === "duo" ? t("Your organisation uses Duo to confirm sign-ins.") : mode === "key" ? t("Insert or touch your security key, or use the passkey on this device.") : mode === "recovery" ? t("Enter one of your two-factor recovery codes.") : t("Enter the 6-digit code from your authenticator app.")}
          </p>
        </div>
      </div>
      {mode !== "key" && mode !== "duo" && (
        <Input
          autoFocus
          key={mode}
          inputMode={mode === "recovery" ? "text" : "numeric"}
          autoComplete="one-time-code"
          placeholder={mode === "recovery" ? "XXXXX-XXXXX" : "123 456"}
          className="mt-5 h-11 text-center font-mono text-[18px] tracking-[0.3em]"
          value={value}
          onChange={(e) => setValue(mode === "recovery" ? e.target.value.toUpperCase() : e.target.value.replace(/[^\d]/g, "").slice(0, 6))}
          aria-label={mode === "recovery" ? t("Recovery code") : t("Authentication code")}
        />
      )}
      {duoUrl && (
        <p className="mt-4 text-[13px] text-fg2" role="status">
          {rich(t("Waiting for you to approve in the Duo window. <a>Open the Duo prompt</a>"), { a: (c) => <a href={duoUrl} target="_blank" rel="noopener noreferrer" className="text-link hover:underline">{c}</a> })}
        </p>
      )}
      {error && <p className="mt-2 text-[13px] text-danger" role="alert">{error}</p>}
      <Button
        type="submit"
        variant="primary"
        size="lg"
        loading={busy}
        disabled={mode === "recovery" ? value.length < 10 : mode === "app" ? value.length !== 6 : false}
        className="mt-4 w-full"
        icon={mode === "key" ? <KeyRound size={16} /> : undefined}
      >
        {mode === "duo" ? t("Continue with Duo") : mode === "key" ? t("Use Security Key") : t("Verify")}
      </Button>
      <div className="mt-4 flex flex-wrap items-start justify-between gap-2 text-[13px]">
        <div className="flex flex-col items-start gap-1.5">
          {others.map((o) => (
            <button key={o.mode} type="button" className="text-link hover:underline" onClick={() => switchTo(o.mode)}>
              {o.label}
            </button>
          ))}
        </div>
        <button type="button" className="text-fg2 hover:underline" onClick={onCancel}>
          {t("Cancel")}
        </button>
      </div>
    </form>
  );
}
