"use client";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { useEffect, useState } from "react";
import { generateSecretKey, DEFAULT_POLICIES, tn, getLocale } from "@openpassword/core";
import { Button, Input, Label } from "@/components/ui";
import { resetCancel, resetComplete, resetConfirm, resetStart, resetStatus, resetVerify } from "@/lib/recovery-api";
import { RESET_PHRASE, type ResetPlan, type ResetStatus } from "@/lib/recovery-types";
import { AuthShell } from "./auth-shell";
import { downloadEmergencyKit, printEmergencyKit } from "./emergency-kit";
import { t } from "@openpassword/core";
import { rich } from "@/lib/i18n-rich";
import { counts } from "@/lib/counts";
import { formatList, uiLocale } from "@/lib/locale";

const when = (at: number) => new Date(at).toLocaleString(uiLocale(), { dateStyle: "long", timeStyle: "short" });

function Losses({ plan }: { plan: ResetPlan }) {
  return (
    <div className="mt-4 rounded-lg bg-danger/10 px-4 py-3 text-[13px] leading-relaxed" data-testid="reset-losses">
      <b>{t("Erased for good from {email}:", { email: plan.email })}</b>
      <ul className="mt-1 list-disc pl-5">
        <li>
          {formatList([counts.vault(plan.vaults), counts.item(plan.items), counts.attachment(plan.files)])}
          {plan.wholeAccount ? <> — {t("everything in {accountName}", { accountName: plan.accountName })}</> : <> — {t("your Personal vault")}</>}
        </li>
        <li>
          {t("{n}, {n2}, two-factor authentication and your recovery code", { n: counts.shareLink(plan.shareLinks), n2: counts.passkey(plan.passkeys) })}
        </li>
        {plan.contacts + plan.contactFor > 0 && <li>{t("Emergency access: your {n}, and your role for {n2}", { n: counts.contact(plan.contacts), n2: counts.person(plan.contactFor) })}</li>}
      </ul>
      {plan.sharedVaults > 0 && <p className="mt-2">{t("{n} stay, but you can't open them until an administrator confirms you again.", { n: counts.sharedVault(plan.sharedVaults) })}</p>}
      {plan.contacts > 0 && <p className="mt-2 font-medium">{t("Ask your emergency contact first: they can get you back in without erasing anything.")}</p>}
      {plan.organisers.length > 0 && <p className="mt-2 font-medium">{t("Ask {names} first: they may be able to recover your account without erasing anything.", { names: new Intl.ListFormat(getLocale(), { type: "disjunction" }).format(plan.organisers) })}</p>}
    </div>
  );
}

/** /recover/reset — the last resort when every way in is lost. The link in an email carries `#id.token`. */
export function StartOver() {
  const router = useRouter();
  const [email, setEmail] = useState("");
  const [code, setCode] = useState("");
  const [resetId, setResetId] = useState<string | null>(null);
  const [status, setStatus] = useState<ResetStatus | null>(null);
  const [cancelLink, setCancelLink] = useState<{ id: string; token: string } | null>(null);
  const [cancelled, setCancelled] = useState(false);
  const [phrase, setPhrase] = useState("");
  const [pw, setPw] = useState("");
  const [pw2, setPw2] = useState("");
  const [secretKey] = useState(() => generateSecretKey());
  const [saved, setSaved] = useState(false);
  const [ack, setAck] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  // taken when the finish screen is shown, so rendering stays pure
  const [now, setNow] = useState(0);

  const run = async (fn: () => Promise<void>) => {
    setBusy(true);
    setError(null);
    try {
      await fn();
    } catch (e) {
      setError(e instanceof Error ? e.message : t("Something went wrong"));
    } finally {
      setNow(Date.now());
      setBusy(false);
    }
  };

  useEffect(() => {
    const read = () => {
      const parts = window.location.hash.slice(1).split(".");
      if (parts.length < 2) return;
      // the secret part leaves the address bar as soon as it's read
      window.history.replaceState(null, "", window.location.pathname);
      if (parts[0] === "cancel") setCancelLink({ id: parts[1], token: parts[2] ?? "" });
      else
        void run(async () => {
          setStatus(await resetStatus(parts[0], parts[1]));
        });
    };
    read();
    window.addEventListener("hashchange", read);
    return () => window.removeEventListener("hashchange", read);
  }, []);

  const form = (onSubmit: () => Promise<void>, children: React.ReactNode) => (
    <form
      onSubmit={(e) => {
        e.preventDefault();
        void run(onSubmit);
      }}
    >
      {children}
      {error && (
        <p role="alert" className="mt-3 rounded-md bg-danger/10 px-3 py-2 text-[13px] text-danger">
          {error}
        </p>
      )}
    </form>
  );
  const heading = (title: string, text?: React.ReactNode) => (
    <>
      <h1 className="text-[22px] font-semibold">{title}</h1>
      {text && <p className="mt-2 text-[13.5px] leading-relaxed text-fg2">{text}</p>}
    </>
  );

  let content: React.ReactNode;
  if (cancelled) {
    content = (
      <>
        {heading(t("Cancelled"), t("Nothing was erased. If you didn't ask to start over, someone else can read your email: change your email password."))}
        <Button variant="primary" size="lg" className="mt-5 w-full" onClick={() => router.push("/app")}>
          {t("Sign in")}
        </Button>
      </>
    );
  } else if (cancelLink) {
    content = form(
      async () => {
        await resetCancel(cancelLink.id, cancelLink.token);
        setCancelled(true);
      },
      <>
        {heading(t("Keep your data?"), t("Someone asked to erase this account's data and start over. Cancelling stops that."))}
        <Button type="submit" variant="primary" size="lg" className="mt-5 w-full" loading={busy}>
          {t("Cancel the request")}
        </Button>
      </>,
    );
  } else if (!status) {
    content = !resetId
      ? form(
          async () => setResetId((await resetStart(email)).resetId),
          <>
            {heading(
              t("Start over"),
              t("Only for when every way back in is lost. Nobody can decrypt your old data, so starting over erases it for good. First, confirm your email address."),
            )}
            <div className="mt-5">
              <Label>{t("Email")}</Label>
              <Input autoFocus type="email" value={email} onChange={(e) => setEmail(e.target.value)} />
            </div>
            <Button type="submit" variant="primary" size="lg" className="mt-5 w-full" loading={busy} disabled={!email.includes("@")}>
              {t("Email me a code")}
            </Button>
          </>,
        )
      : form(
          async () => setStatus(await resetVerify(resetId, code)),
          <>
            {heading(t("Check your email"), t("If {email} has an account here, we sent it a 6-digit code. Nothing is erased yet.", { email }))}
            <div className="mt-5">
              <Label>{t("Code")}</Label>
              <Input autoFocus inputMode="numeric" value={code} onChange={(e) => setCode(e.target.value)} />
            </div>
            <Button type="submit" variant="primary" size="lg" className="mt-5 w-full" loading={busy} disabled={code.replace(/\D/g, "").length !== 6}>
              {t("Continue")}
            </Button>
          </>,
        );
  } else if (status.state === "verified") {
    content = form(
      async () => setStatus(await resetConfirm(status.resetId, status.token, phrase)),
      <>
        {heading(
          t("This erases your data"),
          tn("Nothing happens for {count} day. During that time you're emailed, and the request is cancelled if you use the link in the email or sign in.", "Nothing happens for {count} days. During that time you're emailed, and the request is cancelled if you use the link in the email or sign in.", Math.round(status.delayHours / 24)),
        )}
        <Losses plan={status.plan} />
        <div className="mt-4">
          <Label>
            {rich(t("Type <b>{RESET_PHRASE}</b> to confirm"), { b: (c) => <b>{c}</b> }, { RESET_PHRASE })}
          </Label>
          <Input autoComplete="off" value={phrase} onChange={(e) => setPhrase(e.target.value)} />
        </div>
        <Button type="submit" variant="danger" size="lg" className="mt-5 w-full" loading={busy} disabled={phrase.trim().toLowerCase() !== RESET_PHRASE}>
          {t("Schedule Erasure")}
        </Button>
      </>,
    );
  } else if (status.readyAt! > now) {
    content = (
      <>
        {heading(t("Come back later"), t("You can start over on {date}. We emailed you a link for that, and one to cancel.", { date: when(status.readyAt!) }))}
        <Losses plan={status.plan} />
        <Button size="lg" className="mt-5 w-full" onClick={() => router.push("/app")}>
          {t("Back to sign in")}
        </Button>
      </>
    );
  } else {
    const kit = { name: status.plan.name, email: status.plan.email, secretKey, accountName: status.plan.accountName };
    content = form(
      async () => {
        await resetComplete(status, pw, secretKey, phrase);
        router.replace("/app");
      },
      <>
        {heading(t("Set up your account again"), t("Choose a new password, and save your new Emergency Kit before you finish."))}
        <Losses plan={status.plan} />
        <div className="mt-4 space-y-3">
          <Input type="password" autoComplete="new-password" placeholder={t("New account password")} value={pw} onChange={(e) => setPw(e.target.value)} />
          <Input type="password" autoComplete="new-password" placeholder={t("Confirm password")} value={pw2} onChange={(e) => setPw2(e.target.value)} />
          <code className="block break-all rounded-lg bg-card px-3 py-2 font-mono text-[13px] ring-1 ring-line">{secretKey}</code>
          <div className="flex gap-2">
            <Button
              type="button"
              onClick={() => {
                downloadEmergencyKit(kit);
                setSaved(true);
              }}
            >
              {t("Download Emergency Kit")}
            </Button>
            <Button
              type="button"
              onClick={() => {
                if (printEmergencyKit(kit)) setSaved(true);
              }}
            >
              {t("Print")}
            </Button>
          </div>
          <label className="flex cursor-pointer items-start gap-2.5 text-[13px]">
            <input type="checkbox" className="mt-0.5 size-4 accent-[var(--accent)]" disabled={!saved} checked={ack} onChange={(e) => setAck(e.target.checked)} />
            {t("I saved my new Emergency Kit, and I understand nobody can recover my data if I lose every way in.")}
          </label>
          <div>
            <Label>
              {rich(t("Type <b>{RESET_PHRASE}</b> to confirm"), { b: (c) => <b>{c}</b> }, { RESET_PHRASE })}
            </Label>
            <Input autoComplete="off" value={phrase} onChange={(e) => setPhrase(e.target.value)} />
          </div>
        </div>
        <Button
          type="submit"
          variant="danger"
          size="lg"
          className="mt-5 w-full"
          loading={busy}
          disabled={pw.length < DEFAULT_POLICIES.minPasswordLength || pw !== pw2 || !ack || phrase.trim().toLowerCase() !== RESET_PHRASE}
        >
          {t("Erase and Start Over")}
        </Button>
      </>,
    );
  }

  return (
    <AuthShell
      footer={
        <Link href="/recover/help" className="text-link hover:underline">
          {t("Other ways back in")}
        </Link>
      }
    >
      {content}
    </AuthShell>
  );
}
