"use client";
import { use, useEffect, useMemo, useRef, useState } from "react";
import { browser } from "react-dom";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { Copy, Download, LifeBuoy, Mail, Printer, ShieldCheck } from "lucide-react";
import type { MfaMethods, RequestOptionsJSON } from "@openpassword/core";
import { Button, Input, Label } from "@/components/ui";
import { toast } from "@/components/ui/toast";
import { RecoveryCodeFlow } from "@/lib/account-security";
import { strengthOf } from "@/lib/strength";
import { FriendlyError, boot, useVault } from "@/lib/vault";
import { AuthShell } from "./auth-shell";
import { AppHosts } from "./auth-gate";
import { MfaStep } from "./mfa-step";
import { StrengthMeter } from "./strength-meter";
import { downloadEmergencyKit, printEmergencyKit } from "./emergency-kit";
import { t } from "@openpassword/core";
import { rich } from "@/lib/i18n-rich";
import { uiLocale } from "@/lib/locale";

type Step =
  | { kind: "code" }
  | { kind: "email" }
  | { kind: "waiting"; readyAt: number }
  | { kind: "mfa"; methods: MfaMethods; securityKeyOptions: () => Promise<RequestOptionsJSON>; duoStart: () => Promise<{ url: string; duoTx: string }> }
  | { kind: "password" }
  | { kind: "done"; secretKey: string };

/**
 * "Can't sign in? → Use a recovery code" (individual and family accounts): recovery code + the emailed code
 * (+ the second factor) → a new password and a new Secret Key made on this device → a new Emergency Kit.
 */
export function RecoverWithCode() {
  use(browser("Recovery unlocks your keys in this browser."));
  const router = useRouter();
  const flow = useRef(new RecoveryCodeFlow());
  const [step, setStep] = useState<Step>({ kind: "code" });
  const [email, setEmail] = useState("");
  const [sentTo, setSentTo] = useState("");
  const [code, setCode] = useState("");
  const [emailCode, setEmailCode] = useState("");
  const [pw, setPw] = useState("");
  const [pw2, setPw2] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const me = useVault((s) => s.me);
  const account = useVault((s) => s.account);
  const phase = useVault((s) => s.phase);
  useEffect(() => {
    if (phase === "boot") boot(); // accounts remembered on this device (the recovered one is replaced, the others kept)
  }, [phase]);
  const problem = useMemo(() => (pw.length < 10 ? t("Use at least {min} characters", { min: 10 }) : strengthOf(pw).level < 2 ? t("This password is too easy to guess") : pw !== pw2 ? t("Passwords don't match") : null), [pw, pw2]);

  const act = async (fn: () => Promise<void>) => {
    setBusy(true);
    setError(null);
    try {
      await fn();
    } catch (e) {
      setError(e instanceof FriendlyError ? e.message : t("Something went wrong. Try again."));
    } finally {
      setBusy(false);
    }
  };
  const next = (r: Awaited<ReturnType<RecoveryCodeFlow["verify"]>>) => setStep(r.kind === "ready" ? { kind: "password" } : r);

  if (step.kind === "done") {
    const kit = { name: me?.name ?? sentTo, email: sentTo, secretKey: step.secretKey, accountName: account?.name ?? "" };
    return (
      <AuthShell>
        <ShieldCheck size={26} className="text-success" />
        <h1 className="mt-3 text-[20px] font-semibold">{t("Your account is recovered")}</h1>
        <p className="mt-2 text-[13.5px] leading-relaxed text-fg2">
          {t("You have a new password and a new Secret Key. Save your new Emergency Kit now: your other devices were signed out and need it to sign in again.")}
        </p>
        <div className="mt-4 flex items-center gap-2 rounded-lg bg-[#fff8e6] px-4 py-3 ring-1 ring-[#f5b83d] dark:bg-[#3a2f12] dark:ring-[#8a6a1f]">
          <code className="flex-1 break-all font-mono text-[14px]" data-testid="new-secret-key">
            {step.secretKey}
          </code>
          <button aria-label={t("Copy Secret Key")} onClick={() => (navigator.clipboard.writeText(step.secretKey), toast(t("Secret Key copied"), { icon: "copy" }))} className="rounded p-1.5 text-fg2 hover:text-fg">
            <Copy size={15} />
          </button>
        </div>
        <div className="mt-5 flex flex-wrap gap-2">
          <Button variant="primary" icon={<Download size={15} />} onClick={() => downloadEmergencyKit(kit)}>
            {t("Download Emergency Kit")}
          </Button>
          <Button icon={<Printer size={15} />} onClick={() => printEmergencyKit(kit)}>
            {t("Print")}
          </Button>
        </div>
        <p className="mt-4 rounded-md bg-accent/10 px-3 py-2 text-[12.5px] leading-relaxed">
          {t("Your recovery code still works. If anyone else could have seen it, replace it in Settings → Security.")}
        </p>
        <Button className="mt-5 w-full" size="lg" onClick={() => router.replace("/app")}>
          {t("Open OpenPassword")}
        </Button>
        <AppHosts />
      </AuthShell>
    );
  }

  if (step.kind === "mfa") {
    return (
      <AuthShell>
        <MfaStep
          methods={step.methods}
          securityKeyOptions={step.securityKeyOptions}
          duoStart={step.duoStart}
          onCancel={() => router.replace("/signin")}
          onSubmit={async (c) => {
            next(await flow.current.secondFactor(c));
          }}
        />
        <AppHosts />
      </AuthShell>
    );
  }

  return (
    <AuthShell>
      <span className="flex size-11 items-center justify-center rounded-xl bg-accent/15 text-link">{step.kind === "email" ? <Mail size={22} /> : <LifeBuoy size={22} />}</span>
      <h1 className="mt-4 text-[22px] font-semibold">{step.kind === "password" ? t("Choose a new password") : t("Use a recovery code")}</h1>

      {step.kind === "code" && (
        <form className="mt-2" onSubmit={(e) => (e.preventDefault(), void act(async () => (await flow.current.start(email, code), setSentTo(email.trim().toLowerCase()), setStep({ kind: "email" }))))}>
          <p className="text-[13.5px] leading-relaxed text-fg2">{t("For individual and family accounts. You'll also need access to your email. In a team account, ask an administrator to recover your account.")}</p>
          <div className="mt-5 space-y-4">
            <div>
              <Label htmlFor="rc-email">{t("Email")}</Label>
              <Input id="rc-email" type="email" autoComplete="username" autoFocus required value={email} onChange={(e) => setEmail(e.target.value)} placeholder="you@example.com" />
            </div>
            <div>
              <Label htmlFor="rc-code">{t("Recovery code")}</Label>
              <textarea
                id="rc-code"
                required
                rows={3}
                spellCheck={false}
                autoComplete="off"
                className="w-full resize-none rounded-md bg-input px-3 py-2 font-mono text-[14px] uppercase tracking-wide ring-1 ring-line outline-none focus:ring-2 focus:ring-accent"
                value={code}
                onChange={(e) => setCode(e.target.value)}
                placeholder="XXXXXX-XXXXXX-XXXXXX-…"
              />
            </div>
          </div>
          {error && <p className="mt-3 rounded-md bg-danger/10 px-3 py-2 text-[13px] text-danger" role="alert">{error}</p>}
          <Button type="submit" variant="primary" size="lg" loading={busy} className="mt-5 w-full">
            {t("Continue")}
          </Button>
        </form>
      )}

      {step.kind === "email" && (
        <form className="mt-2" onSubmit={(e) => (e.preventDefault(), void act(async () => next(await flow.current.verify(emailCode))))}>
          <p className="text-[13.5px] leading-relaxed text-fg2">
            {rich(t("If the email address and recovery code match an account, we sent a 6-digit code to <b>{sentTo}</b>. Enter it to continue."), { b: (c) => <b className="text-fg">{c}</b> }, { sentTo })}
          </p>
          <Input
            autoFocus
            inputMode="numeric"
            autoComplete="one-time-code"
            aria-label={t("Code from the email")}
            placeholder="123456"
            className="mt-5 h-11 text-center font-mono text-[18px] tracking-[0.3em]"
            value={emailCode}
            onChange={(e) => setEmailCode(e.target.value.replace(/\D/g, "").slice(0, 6))}
          />
          {error && <p className="mt-3 rounded-md bg-danger/10 px-3 py-2 text-[13px] text-danger" role="alert">{error}</p>}
          <Button type="submit" variant="primary" size="lg" loading={busy} disabled={emailCode.length !== 6} className="mt-4 w-full">
            {t("Verify")}
          </Button>
        </form>
      )}

      {step.kind === "waiting" && (
        <div className="mt-2 text-[13.5px] leading-relaxed text-fg2">
          <p>
            {rich(t("Your recovery code is set to wait before it can reset your account. Come back after <b>{toLocaleString}</b> and use it again to finish."), { b: (c) => <b className="text-fg">{c}</b> }, { toLocaleString: new Date(step.readyAt).toLocaleString(uiLocale(), { dateStyle: "medium", timeStyle: "short" }) })}
          </p>
          <p className="mt-3">{t("Signing in to your account before then cancels this recovery.")}</p>
          <Button className="mt-5 w-full" onClick={() => router.replace("/signin")}>
            {t("Back to sign in")}
          </Button>
        </div>
      )}

      {step.kind === "password" && (
        <form
          className="mt-2 space-y-4"
          onSubmit={(e) => {
            e.preventDefault();
            if (problem) return;
            void act(async () => setStep({ kind: "done", secretKey: await flow.current.complete(pw) }));
          }}
        >
          <p className="text-[13.5px] leading-relaxed text-fg2">{t("A new Secret Key is created on this device too. Your vaults and items stay as they are.")}</p>
          <div>
            <Label htmlFor="rc-pw">{t("New account password")}</Label>
            <Input id="rc-pw" autoFocus type="password" autoComplete="new-password" value={pw} onChange={(e) => setPw(e.target.value)} />
            <StrengthMeter password={pw} />
          </div>
          <div>
            <Label htmlFor="rc-pw2">{t("Confirm password")}</Label>
            <Input id="rc-pw2" type="password" autoComplete="new-password" value={pw2} onChange={(e) => setPw2(e.target.value)} />
          </div>
          {pw && problem && <p className="text-[13px] text-fg2">{problem}</p>}
          {error && <p className="rounded-md bg-danger/10 px-3 py-2 text-[13px] text-danger" role="alert">{error}</p>}
          <Button type="submit" variant="primary" size="lg" className="w-full" loading={busy} disabled={!!problem}>
            {t("Set New Password")}
          </Button>
        </form>
      )}

      <div className="mt-5 text-center text-[13px]">
        <Link href="/signin" className="text-fg2 hover:underline">
          {t("Back to sign in")}
        </Link>
      </div>
      <AppHosts />
    </AuthShell>
  );
}
