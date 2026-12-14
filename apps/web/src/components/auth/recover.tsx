"use client";
import { use, useEffect, useMemo, useState } from "react";
import { browser } from "react-dom";
import Link from "next/link";
import { useSearchParams } from "next/navigation";
import { Copy, Download, KeyRound } from "lucide-react";
import { Button, Input, Label, Spinner } from "@/components/ui";
import { toast } from "@/components/ui/toast";
import { api } from "@/lib/client";
import { strengthOf } from "@/lib/strength";
import { FriendlyError, recoverAccount } from "@/lib/vault";
import { AuthShell } from "./auth-shell";
import { AppHosts } from "./auth-gate";
import { StrengthMeter } from "./strength-meter";
import { downloadEmergencyKit } from "./emergency-kit";
import { t } from "@openpassword/core";

/** The person being recovered chooses a new password; an admin then restores their vault access. */
export function Recover() {
  use(browser("Recovery creates new keys in the browser."));
  const token = useSearchParams().get("token") ?? "";
  const [info, setInfo] = useState<{ email: string; name: string; accountName: string } | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [pw, setPw] = useState("");
  const [pw2, setPw2] = useState("");
  const [busy, setBusy] = useState(false);
  const [done, setDone] = useState<{ secretKey: string } | null>(null);
  useEffect(() => {
    api.recoveryInfo(token).then(setInfo, (e) => setError(e.message));
  }, [token]);
  const problem = useMemo(
    () => (pw.length < 10 ? t("Use at least {min} characters", { min: 10 }) : strengthOf(pw).level < 2 ? t("This password is too easy to guess") : pw !== pw2 ? t("Passwords don't match") : null),
    [pw, pw2],
  );

  if (error) {
    return (
      <AuthShell>
        <h1 className="text-[20px] font-semibold">{t("This link doesn't work")}</h1>
        <p className="mt-2 text-[14px] text-fg2">{error}</p>
        <AppHosts />
      </AuthShell>
    );
  }
  if (!info) {
    return (
      <AuthShell>
        <div className="flex justify-center py-10">
          <Spinner size={22} />
        </div>
      </AuthShell>
    );
  }
  if (done) {
    const kit = { name: info.name, email: info.email, secretKey: done.secretKey, accountName: info.accountName };
    return (
      <AuthShell>
        <KeyRound size={26} className="text-accent" />
        <h1 className="mt-3 text-[20px] font-semibold">{t("Almost there")}</h1>
        <p className="mt-2 text-[13.5px] leading-relaxed text-fg2">
          {t("You have a new Secret Key. Save your new Emergency Kit now. An administrator of {accountName} needs to finish recovery — you'll get an email, and then you can sign in with your new password.", { accountName: info.accountName })}
        </p>
        <div className="mt-4 flex items-center gap-2 rounded-lg bg-[#fff8e6] px-4 py-3 ring-1 ring-[#f5b83d] dark:bg-[#3a2f12] dark:ring-[#8a6a1f]">
          <code className="flex-1 break-all font-mono text-[14px]">{done.secretKey}</code>
          <button aria-label={t("Copy Secret Key")} onClick={() => (navigator.clipboard.writeText(done.secretKey), toast(t("Secret Key copied"), { icon: "copy" }))} className="rounded p-1.5 text-fg2 hover:text-fg">
            <Copy size={15} />
          </button>
        </div>
        <div className="mt-5 flex gap-2">
          <Button variant="primary" icon={<Download size={15} />} onClick={() => downloadEmergencyKit(kit)}>
            {t("Download Emergency Kit")}
          </Button>
          <Link href="/signin?add=1" className="inline-flex h-8 items-center rounded-md px-3.5 text-[13px] font-medium text-link hover:underline">
            {t("Go to sign in")}
          </Link>
        </div>
        <AppHosts />
      </AuthShell>
    );
  }
  return (
    <AuthShell>
      <h1 className="text-[22px] font-semibold">{t("Recover your account")}</h1>
      <p className="mt-1 text-[13.5px] text-fg2">
        {info.name} · {info.email}
      </p>
      <form
        className="mt-6 space-y-4"
        onSubmit={async (e) => {
          e.preventDefault();
          if (problem) return;
          setBusy(true);
          try {
            setDone(await recoverAccount(token, info.email, pw));
          } catch (err) {
            toast(err instanceof FriendlyError ? err.message : t("Recovery failed"), { icon: "error" });
          } finally {
            setBusy(false);
          }
        }}
      >
        <div>
          <Label>{t("New account password")}</Label>
          <Input autoFocus type="password" autoComplete="new-password" value={pw} onChange={(e) => setPw(e.target.value)} />
          <StrengthMeter password={pw} />
        </div>
        <div>
          <Label>{t("Confirm password")}</Label>
          <Input type="password" autoComplete="new-password" value={pw2} onChange={(e) => setPw2(e.target.value)} />
        </div>
        {pw && problem && <p className="text-[13px] text-fg2">{problem}</p>}
        <Button type="submit" variant="primary" size="lg" className="w-full" loading={busy} disabled={!!problem}>
          {t("Create new password")}
        </Button>
      </form>
      <AppHosts />
    </AuthShell>
  );
}
