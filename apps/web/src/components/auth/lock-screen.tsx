"use client";
import { useEffect, useRef, useState } from "react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { ChevronDown, Eye, EyeOff, KeyRound, LogIn, Plus } from "lucide-react";
import { Avatar, Button, Input } from "@/components/ui";
import { Menu } from "@/components/ui/menu";
import { activeKnown, chooseAccount, forgetAccount, unlock, useVault, FriendlyError, NeedsMfa, NeedsSso, SignInAgain, signInWithPasskey, startSso } from "@/lib/vault";
import { webauthnSupported } from "@/lib/webauthn";
import { MfaStep } from "./mfa-step";
import { AuthShell } from "./auth-shell";
import { confirmDialog } from "@/components/ui/modal";
import { BiometricUnlockButton } from "@/components/desktop/biometric-unlock";
import { t } from "@openpassword/core";
import { rich } from "@/lib/i18n-rich";

export function LockScreen() {
  const known = useVault((s) => s.known);
  const activeEmail = useVault((s) => s.activeEmail);
  const k = activeKnown();
  const [pw, setPw] = useState("");
  const [show, setShow] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [shakeKey, setShakeKey] = useState(0);
  const [mfa, setMfa] = useState<NeedsMfa | null>(null);
  const ref = useRef<HTMLInputElement>(null);
  const notice = useVault((s) => s.notice);
  const router = useRouter();
  useEffect(() => ref.current?.focus(), [activeEmail]);
  if (!k) return null;

  const passkey = async () => {
    setBusy(true);
    setError(null);
    try {
      await signInWithPasskey(k.email);
    } catch (err) {
      if (err instanceof NeedsMfa) return setMfa(err);
      setError(err instanceof FriendlyError ? err.message : t("Couldn't unlock"));
    } finally {
      setBusy(false);
    }
  };

  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!pw) return;
    setBusy(true);
    setError(null);
    try {
      await unlock(pw);
    } catch (err) {
      if (err instanceof NeedsMfa) return setMfa(err);
      if (err instanceof NeedsSso) return startSso(err.email);
      // this device's saved details were out of date (new Secret Key elsewhere) or it was removed: sign in again
      if (err instanceof SignInAgain) return router.push(`/signin?add=1&email=${encodeURIComponent(err.email)}`);
      setError(err instanceof FriendlyError ? err.message : t("Couldn't unlock"));
      setShakeKey((x) => x + 1);
      setPw("");
      ref.current?.focus();
    } finally {
      setBusy(false);
    }
  };

  if (mfa) {
    return (
      <AuthShell languagePicker>
        <MfaStep methods={mfa.methods} securityKeyOptions={mfa.securityKeyOptions} duoStart={mfa.duoStart} onCancel={() => (setMfa(null), setPw(""))} onSubmit={(c) => mfa.submit(c)} />
      </AuthShell>
    );
  }
  const sso = k.authMethod === "sso";
  // signed in with a passkey only: there's no Secret Key here, so no password unlock either
  const passkeyOnly = !sso && !k.secretKey;

  return (
    <AuthShell languagePicker>
      <div className="flex flex-col items-center text-center">
        <Menu
          width={300}
          trigger={(
            <button className="group flex flex-col items-center gap-3 rounded-xl px-4 py-2 hover:bg-hover">
              <Avatar name={k.name} color={k.avatarColor} size={64} />
              <span>
                <span className="flex items-center gap-1 text-[17px] font-semibold">
                  {k.accountType === "individual" ? k.name : k.accountName} <ChevronDown size={16} className="text-fg3" />
                </span>
                <span className="block text-[13px] text-fg2">{k.email}</span>
              </span>
            </button>
          )}
          entries={[
            { heading: t("Accounts on this device") },
            ...known.map((a) => ({
              label: a.accountType === "individual" ? a.name : a.accountName,
              description: a.email,
              checked: a.email === activeEmail,
              onSelect: () => chooseAccount(a.email),
            })),
            "separator",
            { label: t("Sign in to another account"), icon: <LogIn size={14} />, onSelect: () => (window.location.href = "/signin?add=1") },
            { label: t("Create a new account"), icon: <Plus size={14} />, onSelect: () => (window.location.href = "/signup") },
            "separator",
            {
              label: t("Remove this account from this device"),
              danger: true,
              onSelect: async () => {
                if (await confirmDialog({ title: t("Remove account from this device?"), message: t("You'll need your Secret Key to sign in again on this device."), confirmLabel: t("Remove"), danger: true })) forgetAccount(k.email);
              },
            },
          ]}
        />
        {sso ? (
          <div className="mt-7 w-full">
            <Button variant="primary" size="lg" className="w-full" onClick={() => startSso(k.email)}>
              {t("Unlock with SSO")}
            </Button>
            <p className="mt-3 text-[12.5px] text-fg2">{t("You'll continue at your identity provider.")}</p>
          </div>
        ) : passkeyOnly ? (
          <div className="mt-7 w-full">
            {notice && (
              <p role="status" className="mb-3 rounded-md bg-accent/10 px-3 py-2 text-left text-[13px] leading-relaxed">
                {notice}
              </p>
            )}
            <Button variant="primary" size="lg" className="w-full" loading={busy} icon={<KeyRound size={16} />} onClick={passkey}>
              {t("Unlock with a passkey")}
            </Button>
            {error && <p className="mt-2 text-[13px] text-danger" role="alert">{error}</p>}
            <p className="mt-3 text-[12.5px] text-fg2">
              {rich(t("To unlock with your password on this device, <link>sign in with your Secret Key</link> once."), { link: (c) => <Link href={`/signin?add=1&email=${encodeURIComponent(k.email)}`} className="text-link hover:underline">{c}</Link> })}
            </p>
          </div>
        ) : (
        <form onSubmit={submit} className="mt-7 w-full">
          {notice && (
            <p role="status" className="mb-3 rounded-md bg-accent/10 px-3 py-2 text-left text-[13px] leading-relaxed">
              {notice}
            </p>
          )}
          <div key={shakeKey} className={`relative ${shakeKey ? "animate-shake" : ""}`}>
            <Input
              ref={ref}
              type={show ? "text" : "password"}
              placeholder={t("Enter your password")}
              autoComplete="current-password"
              value={pw}
              onChange={(e) => setPw(e.target.value)}
              className="h-11 pr-10 text-[15px]"
              invalid={!!error}
              aria-label={t("Password")}
            />
            <button type="button" aria-label={show ? t("Hide password") : t("Show password")} onClick={() => setShow(!show)} className="absolute right-2 top-2.5 rounded p-1 text-fg3 hover:text-fg">
              {show ? <EyeOff size={17} /> : <Eye size={17} />}
            </button>
          </div>
          {error && <p className="mt-2 text-left text-[13px] text-danger" role="alert">{error}</p>}
          <Button type="submit" variant="primary" size="lg" loading={busy} className="mt-4 w-full">
            {busy ? t("Unlocking…") : t("Unlock")}
          </Button>
          {webauthnSupported() && (
            <Button type="button" size="lg" className="mt-2 w-full" disabled={busy} icon={<KeyRound size={16} />} onClick={passkey}>
              {t("Unlock with a passkey")}
            </Button>
          )}
          <BiometricUnlockButton userId={k.userId} onError={setError} />
        </form>
        )}
        <Link href="/signin?forgot=1" className="mt-5 text-[13px] text-link hover:underline">
          {t("Can't sign in?")}
        </Link>
      </div>
    </AuthShell>
  );
}
