"use client";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { KeyRound, LifeBuoy } from "lucide-react";
import { Button } from "@/components/ui";
import { AuthShell } from "./auth-shell";
import { t } from "@openpassword/core";
import { rich } from "@/lib/i18n-rich";

function Way({ title, children }: { title: string; children: React.ReactNode }) {
  return (
    <li className="py-3">
      <b className="block text-[14px] text-fg">{title}</b>
      <span className="mt-0.5 block text-[13px] leading-relaxed text-fg2">{children}</span>
    </li>
  );
}

/** "Can't sign in?": every way back into an account, from the sign-in and unlock screens. */
export function CantSignIn() {
  const router = useRouter();
  return (
    <AuthShell languagePicker>
      <h1 className="text-[22px] font-semibold">{t("Can't sign in?")}</h1>
      <p className="mt-2 text-[13.5px] leading-relaxed text-fg2">
        {t("Your password and Secret Key never leave your devices, so nobody can reset them for you — not even the people running this server. These are the ways back in, best first.")}
      </p>
      <ul className="mt-2 divide-y divide-line">
        <Way title={t("Your Emergency Kit")}>{t("It has your Secret Key, and your password if you wrote it on the printed copy.")}</Way>
        <Way title={t("A device you're still signed in on")}>
          {t("Lost your Secret Key? Open Settings → Account there to see it. It can't replace a forgotten password.")}
        </Way>
        <Way title={t("A passkey")}>
          {rich(t("If you added one, choose <b>Sign in with a passkey</b>. Then set a new password in Settings → Recovery."), { b: (c) => <b>{c}</b> })}
        </Way>
        <Way title={t("Your recovery code")}>
          {t("If you set up a recovery code (individual and family accounts), use it with your email inbox, and your second factor if two-factor is on.")}
        </Way>
        <Way title={t("An administrator")}>{t("In a family or team account, ask an owner or administrator to recover your account from the admin console.")}</Way>
        <Way title={t("Your emergency contact")}>{t("If you chose one, they can ask for access from their own account, in Settings → Recovery.")}</Way>
        <Way title={t("Start over (last resort)")}>
          {rich(t("Erases your data for good and sets the account up again, after an emailed code and a waiting period. <link>Start over…</link>"), { link: (c) => <Link href="/recover/reset" className="text-link hover:underline">{c}</Link> })}
        </Way>
      </ul>
      <Button className="mt-4 w-full" size="lg" icon={<KeyRound size={16} />} onClick={() => router.push("/recover/code")}>
        {t("Use a Recovery Code")}
      </Button>
      <Button className="mt-3 w-full" size="lg" icon={<LifeBuoy size={16} />} onClick={() => router.push("/signin?add=1")}>
        {t("Sign in with a passkey or Emergency Kit")}
      </Button>
      <Button variant="primary" className="mt-3 w-full" size="lg" onClick={() => router.replace("/app")}>
        {t("Back to sign in")}
      </Button>
    </AuthShell>
  );
}
