"use client";
import { CantSignIn } from "./cant-sign-in";
import { use, useEffect, useRef, useState } from "react";
import { browser } from "react-dom";
import Link from "next/link";
import { useRouter, useSearchParams } from "next/navigation";
import { Eye, EyeOff, Info, KeyRound } from "lucide-react";
import { formatSecretKey } from "@openpassword/core";
import { Button, Input, Label } from "@/components/ui";
import { FriendlyError, NeedsMfa, NeedsSso, boot, signIn, signInWithPasskey, startSso, useVault } from "@/lib/vault";
import { webauthnSupported } from "@/lib/webauthn";
import { MfaStep } from "./mfa-step";
import { AuthShell } from "./auth-shell";
import { AppHosts } from "./auth-gate";
import { setupFillFromText, takeSetupFromLocation, type SetupFill } from "@/components/desktop/setup-code";
import { t } from "@openpassword/core";
import { rich } from "@/lib/i18n-rich";

export function SignIn() {
  use(browser("Sign-in reads accounts remembered on this device."));
  const router = useRouter();
  const params = useSearchParams();
  const phase = useVault((s) => s.phase);
  const [email, setEmail] = useState(params.get("email") ?? "");
  const notice = useVault((s) => s.notice);
  const [secretKey, setSecretKey] = useState("");
  const [pw, setPw] = useState("");
  const [show, setShow] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(params.get("sso_error"));
  const [mfa, setMfa] = useState<NeedsMfa | null>(null);
  const [ssoMode, setSsoMode] = useState(false);
  const forgot = params.get("forgot") === "1";
  const pwRef = useRef<HTMLInputElement>(null);

  // A setup code ("Set up another device") fills in the email and Secret Key: pasted into either field, or
  // handed over by the desktop app in the address fragment (#setup=…, never sent to the server).
  const applySetup = (f: SetupFill) => {
    if (!f.ok) return setError(f.error);
    setEmail(f.email);
    setSecretKey(f.secretKey);
    setSsoMode(false);
    setError(null);
    setTimeout(() => pwRef.current?.focus(), 0);
  };
  const onPasteSetup = (e: React.ClipboardEvent<HTMLInputElement>) => {
    const f = setupFillFromText(e.clipboardData.getData("text"));
    if (!f) return;
    e.preventDefault();
    applySetup(f);
  };
  useEffect(() => {
    const fromLocation = () => {
      const f = takeSetupFromLocation();
      if (f) applySetup(f);
    };
    fromLocation();
    window.addEventListener("hashchange", fromLocation);
    return () => window.removeEventListener("hashchange", fromLocation);
  }, []);

  useEffect(() => {
    if (phase === "boot") boot();
    if (phase === "unlocked") router.replace("/app");
    if (phase === "locked" && !params.get("add") && !forgot) router.replace("/app");
  }, [phase, router, params, forgot]);

  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      if (ssoMode) return startSso(email);
      await signIn(email, secretKey, pw);
      router.replace("/app");
    } catch (err) {
      if (err instanceof NeedsMfa) setMfa(err);
      else if (err instanceof NeedsSso) startSso(err.email);
      else setError(err instanceof FriendlyError ? err.message : t("Couldn't sign in"));
    } finally {
      setBusy(false);
    }
  };

  // no email address needed: the passkey says whose it is
  const passkey = async () => {
    setBusy(true);
    setError(null);
    try {
      await signInWithPasskey();
      router.replace("/app");
    } catch (err) {
      if (err instanceof NeedsMfa) setMfa(err);
      else setError(err instanceof FriendlyError ? err.message : t("Couldn't sign in"));
    } finally {
      setBusy(false);
    }
  };

  if (mfa) {
    return (
      <AuthShell>
        <MfaStep
          methods={mfa.methods}
          securityKeyOptions={mfa.securityKeyOptions}
          duoStart={mfa.duoStart}
          onCancel={() => setMfa(null)}
          onSubmit={async (c) => {
            await mfa.submit(c);
            router.replace("/app");
          }}
        />
        <AppHosts />
      </AuthShell>
    );
  }

  if (forgot) return <CantSignIn />;

  return (
    <AuthShell
      languagePicker
      footer={
        <>
          {rich(t("New to OpenPassword? <link>Create an account</link>"), { link: (c) => <Link href="/signup" className="font-medium text-link hover:underline">{c}</Link> })}
          <span aria-hidden> · </span>
          <Link href="/signin?forgot=1" className="text-link hover:underline">
            {t("Can't sign in?")}
          </Link>
        </>
      }
    >
      <h1 className="text-[22px] font-semibold">{ssoMode ? t("Sign in with SSO") : t("Sign in to your account")}</h1>
      <p className="mt-1 text-[13.5px] text-fg2">{ssoMode ? t("Enter your work email. You'll continue at your identity provider.") : t("Enter your account details to sign in on this device.")}</p>
      {notice && (
        <p role="status" className="mt-4 rounded-md bg-accent/10 px-3 py-2 text-[13px] leading-relaxed text-fg">
          {notice}
        </p>
      )}
      <form onSubmit={submit} className="mt-6 space-y-4">
        <div>
          <Label>{t("Email")}</Label>
          <Input type="email" autoComplete="username" autoFocus required value={email} onChange={(e) => setEmail(e.target.value)} onPaste={onPasteSetup} placeholder="you@example.com" />
        </div>
        {!ssoMode && (<>
        <div>
          <Label className="flex items-center gap-1.5">
            {t("Secret Key")}
            <span title={t("Your 34-character Secret Key is in your Emergency Kit, and on any device you've already signed in on.")} className="text-fg3">
              <Info size={13} />
            </span>
          </Label>
          <Input
            required
            autoComplete="off"
            spellCheck={false}
            className="font-mono uppercase tracking-wide"
            value={secretKey}
            onChange={(e) => setSecretKey(e.target.value)}
            onBlur={() => secretKey && setSecretKey(formatSecretKey(secretKey))}
            onPaste={onPasteSetup}
            placeholder="K2-XXXXXX-XXXXXX-XXXXX-XXXXX-XXXXX-XXXXX"
          />
        </div>
        <div>
          <Label>{t("Password")}</Label>
          <div className="relative">
            <Input ref={pwRef} type={show ? "text" : "password"} autoComplete="current-password" required value={pw} onChange={(e) => setPw(e.target.value)} className="pr-10" />
            <button type="button" aria-label={show ? t("Hide password") : t("Show password")} onClick={() => setShow(!show)} className="absolute right-2 top-2 rounded p-0.5 text-fg3 hover:text-fg">
              {show ? <EyeOff size={17} /> : <Eye size={17} />}
            </button>
          </div>
        </div>
        </>)}
        {error && <p className="rounded-md bg-danger/10 px-3 py-2 text-[13px] text-danger">{error}</p>}
        <Button type="submit" variant="primary" size="lg" loading={busy} className="w-full">
          {ssoMode ? t("Continue") : busy ? t("Signing in…") : t("Sign in")}
        </Button>
      </form>
      <div className="mt-5 flex items-center gap-3 text-[12px] text-fg3">
        <div className="h-px flex-1 bg-line" />
        {t("or")}
        <div className="h-px flex-1 bg-line" />
      </div>
      {webauthnSupported() && (
        <Button className="mt-4 w-full" disabled={busy} icon={<KeyRound size={16} />} onClick={passkey}>
          {t("Sign in with a passkey")}
        </Button>
      )}
      <Button className="mt-2 w-full" onClick={() => (setSsoMode(!ssoMode), setError(null))}>
        {ssoMode ? t("Sign in with password and Secret Key") : t("Sign in with SSO")}
      </Button>
      <AppHosts />
    </AuthShell>
  );
}
