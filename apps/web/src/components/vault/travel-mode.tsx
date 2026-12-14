"use client";
import { useEffect, useState, useRef } from "react";
import { KeyRound, Plane } from "lucide-react";
import type { MfaMethods } from "@openpassword/core";
import { Button, Input, Toggle } from "@/components/ui";
import { Modal } from "@/components/ui/modal";
import { toast, toastError } from "@/components/ui/toast";
import { api } from "@/lib/client";
import { setTravelMode, useVault } from "@/lib/vault";
import { openDuoWindow, pollDuo } from "@/lib/duo";
import { t } from "@openpassword/core";
import { formatList } from "@/lib/locale";

/** Names of the vaults that stay on this device while Travel Mode is on (the ones safe for travel). */
export function useTravelVaults(): string[] {
  const vaults = useVault((s) => s.vaults);
  return vaults.map((v) => v.name);
}

/** "Personal and Travel" / "3 vaults" — the vaults Travel Mode keeps, for banners. */
export function travelVaultSummary(names: string[]): string {
  if (!names.length) return t("No vaults are on this device.");
  if (names.length <= 3) return names.length === 1 ? t("Only {name} is on this device.", { name: names[0] }) : t("Only {names} are on this device.", { names: formatList(names) });
  return t("Only the {count} vaults safe for travel are on this device.", { count: names.length });
}

/**
 * Asks for a fresh sign-in before turning Travel Mode off: the account password (and the two-factor code when
 * two-factor is on) go into that one request, so an unlocked app, Touch ID or a browser extension isn't enough.
 */
export function TravelOffDialog({ open, onClose, onDone }: { open: boolean; onClose: () => void; onDone?: () => void }) {
  const me = useVault((s) => s.me);
  const [password, setPassword] = useState("");
  const [otp, setOtp] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  // which second factors this account has (an account may use only security keys)
  const [methods, setMethods] = useState<MfaMethods | null>(null);
  const [useCode, setUseCode] = useState(false);
  const sso = me?.authMethod === "sso";
  useEffect(() => {
    if (!open || sso) return;
    let alive = true;
    api
      .me()
      .then((i) => alive && setMethods(i.mfa ?? null))
      .catch(() => {});
    return () => {
      alive = false;
    };
  }, [open, sso]);
  // when the account requires Duo it replaces the other second factors
  const duo = !!methods?.duo;
  const hasKeys = !duo && (methods?.securityKeys ?? 0) > 0;
  const hasTotp = !duo && (methods ? methods.totp : !!me?.mfaEnabled);
  const needsSecondFactor = hasTotp || hasKeys;
  const showCode = hasTotp || (hasKeys && useCode);
  const waiting = useRef<AbortController | null>(null);
  const close = () => {
    waiting.current?.abort();
    setPassword("");
    setOtp("");
    setError("");
    setUseCode(false);
    onClose();
  };
  const submit = async (securityKey = false) => {
    setBusy(true);
    setError("");
    try {
      let duoTx: string | undefined;
      if (duo && !sso) {
        const popup = openDuoWindow();
        const controller = new AbortController();
        waiting.current = controller;
        try {
          const started = await api.duoConfirmStart();
          duoTx = started.duoTx;
          popup.go(started.url);
          await pollDuo(async () => (await api.duoConfirmStatus(started.duoTx)).status !== "pending", controller.signal);
          if (controller.signal.aborted) return;
        } finally {
          popup.close();
        }
      }
      await setTravelMode(false, { password, otp, securityKey, duo: duoTx });
      toast(t("Travel Mode is off"));
      close();
      onDone?.();
    } catch (e) {
      setError(e instanceof Error ? e.message : t("Couldn't turn off Travel Mode"));
    } finally {
      setBusy(false);
    }
  };
  return (
    <Modal open={open} onClose={close} title={t("Turn off Travel Mode")} width={420}>
      <form
        className="p-5"
        onSubmit={(e) => {
          e.preventDefault();
          void submit();
        }}
      >
        <p className="text-[13.5px] text-fg2">
          {sso ? t("Vaults that aren't safe for travel come back to your devices. To turn Travel Mode off, sign in again with single sign-on — then turn it off right away.") : t("Vaults that aren't safe for travel come back to your devices. Sign in again to confirm it's you: unlocking the app isn't enough.")}
        </p>
        {!sso && (
          <div className="mt-4 grid gap-2">
            <Input type="password" autoComplete="current-password" autoFocus placeholder={t("Account password")} aria-label={t("Account password")} value={password} onChange={(e) => setPassword(e.target.value)} />
            {showCode && (
              <Input
                inputMode={hasTotp ? "numeric" : "text"}
                autoComplete="one-time-code"
                placeholder={hasTotp ? t("Two-factor code") : t("Two-factor recovery code")}
                aria-label={t("Two-factor code")}
                value={otp}
                onChange={(e) => setOtp(e.target.value)}
              />
            )}
            {hasKeys && (
              <Button type="button" size="sm" icon={<KeyRound size={14} />} loading={busy} disabled={!password} onClick={() => void submit(true)}>
                {t("Use security key")}
              </Button>
            )}
            {hasKeys && !hasTotp && !useCode && (
              <button type="button" className="justify-self-start text-[12.5px] text-link hover:underline" onClick={() => setUseCode(true)}>
                {t("Use a recovery code instead")}
              </button>
            )}
          </div>
        )}
        {error && <p className="mt-3 rounded-md bg-danger/10 px-3 py-2 text-[13px] text-danger">{error}</p>}
        <div className="mt-4 flex justify-end gap-2">
          <Button type="button" size="sm" onClick={close}>
            {t("Cancel")}
          </Button>
          <Button type="submit" size="sm" variant="primary" loading={busy} disabled={!sso && (!password || (needsSecondFactor && !otp.trim()))}>
            {duo && !sso ? t("Confirm with Duo and Turn Off") : t("Turn Off Travel Mode")}
          </Button>
        </div>
      </form>
    </Modal>
  );
}

/** The Travel Mode switch of the Security settings: on in one click, off only after a fresh sign-in. */
export function TravelModeSwitch({ disabled }: { disabled?: boolean }) {
  const travelMode = useVault((s) => s.travelMode);
  const managed = useVault((s) => !!s.me?.travelManaged);
  const [asking, setAsking] = useState(false);
  return (
    <>
      <Toggle
        checked={travelMode}
        disabled={disabled || (travelMode && managed)}
        onChange={(v) => {
          if (!v) return setAsking(true);
          setTravelMode(true)
            .then(() => toast(t("Travel Mode is on")))
            .catch(toastError);
        }}
        label={t("Travel Mode")}
      />
      <TravelOffDialog open={asking} onClose={() => setAsking(false)} />
    </>
  );
}

/** Settings → Security: which vaults stay on this device while Travel Mode is on. */
export function TravelModeNote() {
  const travelMode = useVault((s) => s.travelMode);
  const names = useTravelVaults();
  if (!travelMode) return null;
  return (
    <div className="-mt-1.5 mb-2 flex items-start gap-2 rounded-lg bg-warn/10 px-3 py-2 text-[12.5px] text-warn ring-1 ring-warn/25">
      <Plane size={14} className="mt-px shrink-0" aria-hidden /> {travelVaultSummary(names)}
    </div>
  );
}
