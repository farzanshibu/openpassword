"use client";
import { useEffect, useState } from "react";
import QRCode from "qrcode";
import { Copy, Download, KeyRound, ShieldCheck, Smartphone } from "lucide-react";
import { ApiError } from "@openpassword/core";
import { Button, Input, Spinner } from "@/components/ui";
import { toast, toastError } from "@/components/ui/toast";
import { AuthShell } from "@/components/auth/auth-shell";
import { api } from "@/lib/client";
import { addSecurityKey } from "@/lib/account-security";
import { lock, refreshMe, sync, useVault } from "@/lib/vault";
import { webauthnSupported } from "@/lib/webauthn";
import { t } from "@openpassword/core";
import { rich } from "@/lib/i18n-rich";

function RecoveryCodes({ codes, onDone }: { codes: string[]; onDone: () => void }) {
  const text = codes.join("\n");
  return (
    <div>
      <div className="flex items-center gap-2 text-success">
        <ShieldCheck size={20} />
        <span className="text-[15px] font-semibold">{t("Two-factor authentication is on")}</span>
      </div>
      <p className="mt-2 text-[13px] leading-relaxed text-fg2">{t("Save these recovery codes. Each one signs you in once if you lose your phone. They won't be shown again.")}</p>
      <div className="mt-3 grid grid-cols-2 gap-1.5 rounded-xl bg-input p-4 font-mono text-[13.5px] ring-1 ring-line">
        {codes.map((c) => (
          <span key={c}>{c}</span>
        ))}
      </div>
      <div className="mt-3 flex gap-2">
        <Button size="sm" icon={<Copy size={13} />} onClick={() => (navigator.clipboard.writeText(text), toast(t("Recovery codes copied"), { icon: "copy" }))}>
          {t("Copy")}
        </Button>
        <Button
          size="sm"
          icon={<Download size={13} />}
          onClick={() => {
            const a = document.createElement("a");
            a.href = URL.createObjectURL(new Blob([`${t("OpenPassword recovery codes")}\n\n${text}\n`], { type: "text/plain" }));
            a.download = "OpenPassword-recovery-codes.txt";
            a.click();
          }}
        >
          {t("Download")}
        </Button>
        <Button size="sm" variant="primary" className="ml-auto" onClick={onDone}>
          {t("Done")}
        </Button>
      </div>
    </div>
  );
}

/** Scan a QR code, confirm with a code, then show recovery codes. */
export function MfaSetupPanel({ onDone }: { onDone: () => void }) {
  const [setup, setSetup] = useState<{ secret: string; uri: string; qr: string } | null>(null);
  const [code, setCode] = useState("");
  const [busy, setBusy] = useState(false);
  const [codes, setCodes] = useState<string[] | null>(null);
  useEffect(() => {
    let alive = true;
    api
      .mfaSetup()
      .then(async (s) => alive && setSetup({ ...s, qr: await QRCode.toDataURL(s.uri, { margin: 1, width: 360 }) }))
      .catch(toastError);
    return () => {
      alive = false;
    };
  }, []);
  if (codes) return <RecoveryCodes codes={codes} onDone={() => void refreshMe().then(onDone)} />;
  if (!setup) return <div className="flex justify-center py-10"><Spinner /></div>;
  return (
    <form
      onSubmit={async (e) => {
        e.preventDefault();
        setBusy(true);
        try {
          const r = await api.mfaEnable(code);
          // already on (with a security key): no new recovery codes. Refresh the account only when done: when two-factor
          // is required, that swaps this screen for the vault, and the codes must be seen first.
          if (r.recoveryCodes.length) setCodes(r.recoveryCodes);
          else {
            toast(t("Authenticator app added"));
            await refreshMe();
            onDone();
          }
        } catch (err) {
          toastError(err instanceof ApiError ? err : new Error(t("Couldn't turn on two-factor authentication")));
          setCode("");
        } finally {
          setBusy(false);
        }
      }}
    >
      <ol className="space-y-4 text-[13.5px]">
        <li>
          <b>1.</b> {" "}{t("Scan this QR code with an authenticator app (or any app that supports one-time passwords).")}
          <div className="mt-3 flex flex-col items-center gap-3 sm:flex-row sm:items-start">
            {/* eslint-disable-next-line @next/next/no-img-element */}
            <img src={setup.qr} alt={t("QR code for your authenticator app")} width={168} height={168} className="rounded-lg bg-white p-1.5" />
            <div className="min-w-0 text-[12.5px] text-fg2">
              {rich(t("Can't scan it? Enter this setup key:<code>{trim}</code>"), { code: (c) => <code className="mt-1 block break-all rounded-md bg-input px-2 py-1.5 font-mono text-[12.5px] text-fg ring-1 ring-line">{c}</code> }, { trim: setup.secret.replace(/(.{4})/g, "$1 ").trim() })}
            </div>
          </div>
        </li>
        <li>
          <b>2.</b> {" "}{t("Enter the 6-digit code the app shows.")}
          <Input
            className="mt-2 h-11 text-center font-mono text-[18px] tracking-[0.3em]"
            inputMode="numeric"
            autoComplete="one-time-code"
            placeholder="123456"
            value={code}
            onChange={(e) => setCode(e.target.value.replace(/\D/g, "").slice(0, 6))}
            aria-label={t("Authentication code")}
          />
        </li>
      </ol>
      <Button type="submit" variant="primary" className="mt-4 w-full" loading={busy} disabled={code.length !== 6}>
        {t("Turn on two-factor authentication")}
      </Button>
    </form>
  );
}

/** Shown instead of the vault when the account requires two-factor authentication and it isn't on yet. */
export function MfaRequiredScreen() {
  const account = useVault((s) => s.account);
  const [method, setMethod] = useState<"app" | "key">("app");
  const [busy, setBusy] = useState(false);
  const [codes, setCodes] = useState<string[] | null>(null);
  const addKey = async () => {
    setBusy(true);
    try {
      const r = await addSecurityKey(t("Security key"), { refresh: false });
      if (r.recoveryCodes) setCodes(r.recoveryCodes);
      else await refreshMe().then(() => sync(true));
    } catch (e) {
      toastError(e);
    } finally {
      setBusy(false);
    }
  };
  return (
    <AuthShell>
      <span className="flex size-11 items-center justify-center rounded-xl bg-accent/15 text-link">
        {method === "key" ? <KeyRound size={22} /> : <Smartphone size={22} />}
      </span>
      <h1 className="mt-4 text-[20px] font-semibold">{t("Turn on two-factor authentication")}</h1>
      <p className="mt-1 mb-5 text-[13.5px] text-fg2">{t("{name} requires two-factor authentication. Set it up to open your vaults.", { name: account?.name ?? "" })}</p>
      {codes ? (
        <RecoveryCodes codes={codes} onDone={() => void refreshMe().then(() => sync(true))} />
      ) : method === "app" ? (
        <MfaSetupPanel onDone={() => sync(true)} />
      ) : (
        <div>
          <p className="text-[13.5px] leading-relaxed text-fg2">{t("Insert or touch your security key when your browser asks (a passkey on this device works too). You can name it and add more in Settings → Security.")}</p>
          <Button variant="primary" className="mt-4 w-full" loading={busy} icon={<KeyRound size={15} />} onClick={addKey}>
            {t("Add Security Key")}
          </Button>
        </div>
      )}
      {!codes && webauthnSupported() && (
        <button className="mt-4 block text-[13px] text-link hover:underline" onClick={() => setMethod(method === "app" ? "key" : "app")}>
          {method === "app" ? t("Use a security key instead") : t("Use an authenticator app instead")}
        </button>
      )}
      <button className="mt-4 text-[13px] text-fg2 hover:underline" onClick={() => lock()}>
        {t("Lock and do this later")}
      </button>
    </AuthShell>
  );
}
