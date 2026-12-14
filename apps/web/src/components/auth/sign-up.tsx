"use client";
import { use, useEffect, useMemo, useState } from "react";
import { browser } from "react-dom";
import Link from "next/link";
import { useRouter, useSearchParams } from "next/navigation";
import { Building2, Check, Copy, Download, Eye, EyeOff, Lock, Mail, Printer, User, Users } from "lucide-react";
import { ApiError, generateSecretKey, type AccountType, type SignupConfig } from "@openpassword/core";
import { Button, Input, Label, cx } from "@/components/ui";
import { EmailUnverifiedError, FriendlyError, signUp, startSso } from "@/lib/vault";
import { api } from "@/lib/client";
import { strengthOf } from "@/lib/strength";
import { AuthShell } from "./auth-shell";
import { AppHosts } from "./auth-gate";
import { StrengthMeter } from "./strength-meter";
import { downloadEmergencyKit, printEmergencyKit } from "./emergency-kit";
import { toast } from "@/components/ui/toast";
import { msg, t } from "@openpassword/core";
import { rich } from "@/lib/i18n-rich";

type Step = "plan" | "details" | "verify" | "secret" | "password" | "kit" | "creating";

const PLANS: { type: AccountType; title: string; text: string; icon: typeof User }[] = [
  { type: "individual", title: msg("Individual"), text: msg("Just for you. Store passwords, cards, documents and more."), icon: User },
  { type: "family", title: msg("Family"), text: msg("Share passwords and more with up to 5 family members."), icon: Users },
  { type: "business", title: msg("Teams & Business"), text: msg("Secure your team with shared vaults, policies and an admin console."), icon: Building2 },
];

const MIN_LENGTH = 10;

export function SignUp() {
  use(browser("Account creation runs in the browser."));
  const router = useRouter();
  const params = useSearchParams();
  const inviteToken = params.get("invite") ?? undefined;
  const [invite, setInvite] = useState<{ email: string; accountName: string; invitedBy: string; sso?: boolean; ssoEnforced?: boolean } | null>(null);
  const [step, setStep] = useState<Step>(inviteToken ? "details" : "plan");
  const [plan, setPlan] = useState<AccountType>("individual");
  const [name, setName] = useState("");
  const [email, setEmail] = useState("");
  const [accountName, setAccountName] = useState("");
  const [pw, setPw] = useState("");
  const [pw2, setPw2] = useState("");
  const [show, setShow] = useState(false);
  const [kitSaved, setKitSaved] = useState(false);
  // the acknowledgement can only be ticked after the kit was actually downloaded or printed
  const [kitGot, setKitGot] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [config, setConfig] = useState<SignupConfig | null>(null);
  const [verification, setVerification] = useState<{ id: string; email: string } | null>(null);
  const [code, setCode] = useState("");
  const [verified, setVerified] = useState<{ email: string; token: string } | null>(null);
  const [busy, setBusy] = useState(false);
  const secretKey = useMemo(() => generateSecretKey(), []);

  useEffect(() => {
    api
      .signupConfig()
      .then(setConfig)
      .catch(() => setConfig({ open: true, emailVerification: true }));
  }, []);

  useEffect(() => {
    if (!inviteToken) return;
    api
      .invitation(inviteToken)
      .then((i) => {
        setInvite(i);
        setEmail(i.email);
      })
      .catch((e) => setError(e.message));
  }, [inviteToken]);

  const strength = pw ? strengthOf(pw) : null;
  const pwProblem =
    pw.length < MIN_LENGTH ? t("Use at least {min} characters", { min: MIN_LENGTH }) : strength && strength.level < 2 ? t("This password is too easy to guess") : pw !== pw2 ? t("Passwords don't match") : null;

  const needsVerification = !inviteToken && (config?.emailVerification ?? true);
  const normalizedEmail = email.trim().toLowerCase();

  /** Details → (email code) → Secret Key. An address confirmed earlier in this sign-up isn't asked again. */
  const afterDetails = async () => {
    setError(null);
    if (!needsVerification || verified?.email === normalizedEmail) return setStep("secret");
    setBusy(true);
    try {
      const r = await api.signupEmail(normalizedEmail);
      setVerification({ id: r.verificationId, email: normalizedEmail });
      setCode("");
      setStep("verify");
    } catch (e) {
      setError(e instanceof ApiError ? e.message : t("Can't reach the server. Check your connection and try again."));
    } finally {
      setBusy(false);
    }
  };

  const resend = async () => {
    if (!verification) return;
    setError(null);
    setBusy(true);
    try {
      const r = await api.signupEmail(verification.email);
      setVerification({ id: r.verificationId, email: verification.email });
      setCode("");
      toast(t("We sent a new code to {email}", { email: verification.email }), { icon: "success" });
    } catch (e) {
      setError(e instanceof ApiError ? e.message : t("Can't reach the server. Check your connection and try again."));
    } finally {
      setBusy(false);
    }
  };

  const confirmCode = async () => {
    if (!verification) return;
    setError(null);
    setBusy(true);
    try {
      const r = await api.signupEmailVerify(verification.id, code.replace(/\D/g, ""));
      setVerified({ email: verification.email, token: r.emailToken });
      setStep("secret");
    } catch (e) {
      setError(e instanceof ApiError ? e.message : t("Can't reach the server. Check your connection and try again."));
    } finally {
      setBusy(false);
    }
  };

  const create = async () => {
    setStep("creating");
    setError(null);
    try {
      const emailToken = verified?.email === normalizedEmail ? verified.token : undefined;
      await signUp({ name, email, password: pw, accountType: plan, accountName: accountName || undefined, inviteToken, emailToken }, secretKey);
      router.replace("/app");
    } catch (e) {
      if (e instanceof EmailUnverifiedError) {
        setVerified(null);
        setError(e.message);
        setStep("details");
        return;
      }
      setError(e instanceof FriendlyError ? e.message : t("Couldn't create your account"));
      setStep("kit");
    }
  };

  const kit = { name, email, secretKey, accountName: invite?.accountName ?? (accountName || name) };
  const steps: Step[] = [...(inviteToken ? [] : (["plan"] as Step[])), "details", ...(needsVerification ? (["verify"] as Step[]) : []), "secret", "password", "kit"];
  const stepIndex = steps.indexOf(step);
  const closed = !inviteToken && config?.open === false;

  return (
    <AuthShell
      languagePicker={step === (inviteToken ? "details" : "plan")}
      wide={step === "plan"}
      footer={
        <>
          {rich(t("Already have an account? <link>Sign in</link>"), { link: (c) => <Link href="/signin?add=1" className="font-medium text-link hover:underline">{c}</Link> })}
        </>
      }
    >
      {closed && (
        <div className="flex flex-col items-center py-4 text-center">
          <div className="flex size-12 items-center justify-center rounded-full bg-card ring-1 ring-line">
            <Lock size={20} className="text-fg2" />
          </div>
          <h1 className="mt-4 text-[20px] font-semibold">{t("This server isn't accepting new accounts")}</h1>
          <p className="mt-2 text-[13.5px] leading-relaxed text-fg2">{t("To join, ask an administrator of your team or family to send you an invitation.")}</p>
          <Button variant="primary" size="lg" className="mt-6 w-full" onClick={() => router.push("/signin")}>
            {t("Sign in instead")}
          </Button>
        </div>
      )}

      {!closed && step !== "creating" && (
        <div className="mb-6 flex gap-1.5" aria-hidden>
          {steps.map((st, i) => (
            <div key={st} className={cx("h-1 flex-1 rounded-full", i <= stepIndex ? "bg-accent" : "bg-line")} />
          ))}
        </div>
      )}

      {!closed && step === "plan" && (
        <>
          <h1 className="text-[22px] font-semibold">{t("Create your account")}</h1>
          <p className="mt-1 text-[13.5px] text-fg2">{t("Choose who this account is for. You can invite people later.")}</p>
          <div className="mt-6 grid gap-3 sm:grid-cols-3">
            {PLANS.map((p) => (
              <button
                key={p.type}
                onClick={() => setPlan(p.type)}
                className={cx("rounded-xl p-4 text-left ring-1 transition-colors", plan === p.type ? "bg-listsel ring-2 ring-accent" : "bg-card ring-line hover:ring-line-strong")}
              >
                <p.icon size={22} className="text-accent" />
                <div className="mt-3 text-[15px] font-semibold">{t(p.title)}</div>
                <div className="mt-1 text-[12.5px] leading-snug text-fg2">{t(p.text)}</div>
              </button>
            ))}
          </div>
          <Button variant="primary" size="lg" className="mt-6 w-full" onClick={() => setStep("details")}>
            {t("Continue")}
          </Button>
        </>
      )}

      {step === "details" && (
        <form
          onSubmit={(e) => {
            e.preventDefault();
            void afterDetails();
          }}
        >
          <h1 className="text-[22px] font-semibold">{invite ? t("Join {accountName}", { accountName: invite.accountName }) : t("Tell us about you")}</h1>
          {invite && <p className="mt-1 text-[13.5px] text-fg2">{t("{invitedBy} invited you to join their account.", { invitedBy: invite.invitedBy })}</p>}
          {invite?.sso && (
            <div className="mt-5 rounded-xl bg-card p-4 ring-1 ring-line">
              <div className="text-[14px] font-medium">{invite.ssoEnforced ? t("Your team uses single sign-on") : t("Sign up with single sign-on")}</div>
              <p className="mt-1 text-[12.5px] text-fg2">{t("Use your work account at your identity provider. You won't need an account password or Secret Key.")}</p>
              <Button type="button" variant="primary" className="mt-3 w-full" onClick={() => startSso(invite.email, inviteToken)}>
                {t("Continue with SSO")}
              </Button>
            </div>
          )}
          {error && !invite && <p className="mt-3 rounded-md bg-danger/10 px-3 py-2 text-[13px] text-danger">{error}</p>}
          {!invite?.ssoEnforced && (
          <div className="mt-6 space-y-4">
            <div>
              <Label>{t("Name")}</Label>
              <Input required autoFocus autoComplete="name" value={name} onChange={(e) => setName(e.target.value)} placeholder={t("Your full name")} />
            </div>
            <div>
              <Label>{t("Email")}</Label>
              <Input required type="email" autoComplete="email" value={email} disabled={!!invite} onChange={(e) => setEmail(e.target.value)} placeholder="you@example.com" />
            </div>
            {!invite && plan !== "individual" && (
              <div>
                <Label>{plan === "family" ? t("Family name") : t("Team name")}</Label>
                <Input required value={accountName} onChange={(e) => setAccountName(e.target.value)} placeholder={plan === "family" ? t("The Smiths") : t("Acme Inc.")} />
              </div>
            )}
          </div>
          )}
          <div className="mt-6 flex gap-2">
            {!inviteToken && (
              <Button type="button" size="lg" onClick={() => setStep("plan")}>
                {t("Back")}
              </Button>
            )}
            {!invite?.ssoEnforced && (
              <Button type="submit" variant="primary" size="lg" className="flex-1" loading={busy} disabled={(!!inviteToken && !invite) || (!inviteToken && !config)}>
                {invite?.sso ? t("Continue with a password instead") : t("Continue")}
              </Button>
            )}
          </div>
        </form>
      )}

      {step === "verify" && verification && (
        <form
          onSubmit={(e) => {
            e.preventDefault();
            void confirmCode();
          }}
        >
          <div className="flex size-11 items-center justify-center rounded-full bg-accent/10">
            <Mail size={20} className="text-accent" />
          </div>
          <h1 className="mt-4 text-[22px] font-semibold">{t("Check your email")}</h1>
          <p className="mt-2 text-[13.5px] leading-relaxed text-fg2">
            {rich(t("Enter the 6-digit code we sent to <span>{email}</span>. It expires in 15 minutes."), { span: (c) => <span className="font-medium text-fg">{c}</span> }, { email: verification.email })}
          </p>
          <div className="mt-5">
            <Label>{t("Verification code")}</Label>
            <Input
              autoFocus
              required
              inputMode="numeric"
              autoComplete="one-time-code"
              aria-label={t("Verification code")}
              value={code}
              maxLength={7}
              onChange={(e) => setCode(e.target.value.replace(/[^\d ]/g, ""))}
              placeholder="123456"
              className="font-mono text-[17px] tracking-[0.3em]"
            />
          </div>
          {error && <p className="mt-3 rounded-md bg-danger/10 px-3 py-2 text-[13px] text-danger">{error}</p>}
          <p className="mt-4 text-[12.5px] text-fg2">
            {t("Didn't get it? Check your spam folder, or")}{" "}
            <button type="button" className="font-medium text-link hover:underline disabled:opacity-50" disabled={busy} onClick={() => void resend()}>
              {t("send a new code")}
            </button>
            .
          </p>
          <div className="mt-6 flex gap-2">
            <Button
              type="button"
              size="lg"
              onClick={() => {
                setError(null);
                setStep("details");
              }}
            >
              {t("Back")}
            </Button>
            <Button type="submit" variant="primary" size="lg" className="flex-1" loading={busy} disabled={code.replace(/\D/g, "").length !== 6}>
              {t("Continue")}
            </Button>
          </div>
        </form>
      )}

      {step === "secret" && (
        <>
          <h1 className="text-[22px] font-semibold">{t("This is your Secret Key")}</h1>
          <p className="mt-2 text-[13.5px] leading-relaxed text-fg2">
            {t("Your Secret Key is created on this device and combined with your password to encrypt your data. It's never sent to the server. You'll need it to sign in on new devices.")}
          </p>
          <div className="mt-5 flex items-center gap-2 rounded-lg bg-[#fff8e6] px-4 py-3.5 ring-1 ring-[#f5b83d] dark:bg-[#3a2f12] dark:ring-[#8a6a1f]">
            <code className="flex-1 break-all font-mono text-[15px] font-medium tracking-wide">{secretKey}</code>
            <button
              aria-label={t("Copy Secret Key")}
              className="rounded p-1.5 text-fg2 hover:bg-black/10 hover:text-fg"
              onClick={() => {
                navigator.clipboard.writeText(secretKey);
                toast(t("Secret Key copied"), { icon: "copy" });
              }}
            >
              <Copy size={16} />
            </button>
          </div>
          <div className="mt-6 flex gap-2">
            <Button size="lg" onClick={() => setStep(needsVerification ? "verify" : "details")}>
              {t("Back")}
            </Button>
            <Button variant="primary" size="lg" className="flex-1" onClick={() => setStep("password")}>
              {t("Continue")}
            </Button>
          </div>
        </>
      )}

      {step === "password" && (
        <form
          onSubmit={(e) => {
            e.preventDefault();
            if (!pwProblem) setStep("kit");
          }}
        >
          <h1 className="text-[22px] font-semibold">{t("Create your account password")}</h1>
          <p className="mt-2 text-[13.5px] leading-relaxed text-fg2">{t("This is the one password you'll need to remember. Make it long and unique. If you forget it, it can't be reset.")}</p>
          <div className="mt-5 space-y-4">
            <div>
              <Label>{t("Password")}</Label>
              <div className="relative">
                <Input autoFocus type={show ? "text" : "password"} autoComplete="new-password" value={pw} onChange={(e) => setPw(e.target.value)} className="pr-10" />
                <button type="button" aria-label={show ? t("Hide password") : t("Show password")} onClick={() => setShow(!show)} className="absolute right-2 top-2 rounded p-0.5 text-fg3 hover:text-fg">
                  {show ? <EyeOff size={17} /> : <Eye size={17} />}
                </button>
              </div>
              <StrengthMeter password={pw} />
            </div>
            <div>
              <Label>{t("Confirm password")}</Label>
              <Input type={show ? "text" : "password"} autoComplete="new-password" value={pw2} onChange={(e) => setPw2(e.target.value)} />
            </div>
            {pw && pwProblem && <p className="text-[13px] text-fg2">{pwProblem}</p>}
          </div>
          <div className="mt-6 flex gap-2">
            <Button type="button" size="lg" onClick={() => setStep("secret")}>
              {t("Back")}
            </Button>
            <Button type="submit" variant="primary" size="lg" className="flex-1" disabled={!!pwProblem}>
              {t("Continue")}
            </Button>
          </div>
        </form>
      )}

      {step === "kit" && (
        <>
          <h1 className="text-[22px] font-semibold">{t("Save your Emergency Kit")}</h1>
          <p className="mt-2 text-[13.5px] leading-relaxed text-fg2">
            {t("Your Emergency Kit has your sign-in details and Secret Key. Save it now, and write your password on a printed copy. Keep it somewhere safe.")}
          </p>
          <div className="mt-5 rounded-xl bg-card p-4 ring-1 ring-line">
            <div className="text-[11px] font-semibold uppercase tracking-wider text-fg3">{t("Emergency Kit")}</div>
            <div className="mt-2 text-[13px]">
              <div className="text-fg2">{email}</div>
              <code className="mt-1 block font-mono text-[13px]">{secretKey}</code>
            </div>
            <div className="mt-4 flex flex-wrap gap-2">
              <Button
                variant="primary"
                icon={<Download size={15} />}
                onClick={() => {
                  downloadEmergencyKit(kit);
                  setKitGot(true);
                }}
              >
                {t("Download")}
              </Button>
              <Button
                icon={<Printer size={15} />}
                onClick={() => {
                  if (printEmergencyKit(kit)) setKitGot(true);
                }}
              >
                {t("Print")}
              </Button>
            </div>
          </div>
          <div className="mt-4 rounded-lg bg-danger/10 px-4 py-3 text-[13px] leading-relaxed" role="note">
            {rich(t("<b>Nobody can recover your data for you</b> — not OpenPassword, and not the person who runs this server. If you lose your password, your Secret Key and every recovery method, your data is gone. After signing up, set up a second way back in (a recovery code, a passkey or an emergency contact)."), { b: (c) => <b>{c}</b> })}
          </div>
          <label className="mt-4 flex cursor-pointer items-start gap-2.5 text-[13.5px]">
            <input type="checkbox" className="mt-0.5 size-4 accent-[var(--accent)]" disabled={!kitGot} checked={kitSaved} onChange={(e) => setKitSaved(e.target.checked)} />
            {t("I saved my Emergency Kit, and I understand that nobody can recover my data without it or another recovery method")}
          </label>
          {!kitGot && <p className="mt-1.5 text-[12px] text-fg3">{t("Download or print the kit to continue.")}</p>}
          {error && <p className="mt-3 rounded-md bg-danger/10 px-3 py-2 text-[13px] text-danger">{error}</p>}
          <div className="mt-6 flex gap-2">
            <Button size="lg" onClick={() => setStep("password")}>
              {t("Back")}
            </Button>
            <Button variant="primary" size="lg" className="flex-1" disabled={!kitSaved} onClick={create}>
              {t("Create account")}
            </Button>
          </div>
        </>
      )}

      {step === "creating" && (
        <div className="flex flex-col items-center py-8 text-center">
          <div className="relative size-14">
            <div className="absolute inset-0 animate-spin rounded-full border-[3px] border-line border-t-accent" />
            <Check size={22} className="absolute inset-0 m-auto text-accent opacity-0" />
          </div>
          <h1 className="mt-5 text-[18px] font-semibold">{t("Creating your account…")}</h1>
          <p className="mt-1 text-[13px] text-fg2">{t("Generating your encryption keys on this device.")}</p>
        </div>
      )}
      <AppHosts />
    </AuthShell>
  );
}
