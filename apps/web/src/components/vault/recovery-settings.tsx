"use client";
import { useEffect, useState, type ReactNode } from "react";
import Link from "next/link";
import { Button, Input, Label } from "@/components/ui";
import { Badge } from "@/components/ui/badge";
import { Modal, promptDialog } from "@/components/ui/modal";
import { toast, toastError } from "@/components/ui/toast";
import { downloadEmergencyKit, printEmergencyKit } from "@/components/auth/emergency-kit";
import { cancelPendingReset, knownSecretKey, resetPasswordWithPasskey, testEmergencyKit, testPasskey, testRecoveryCode } from "@/lib/recovery-api";
import { useVault } from "@/lib/vault";
import { webauthnSupported } from "@/lib/webauthn";
import { RecoveryCodeSection } from "./account-security";
import { EmergencyContacts } from "./emergency-contacts";
import { refreshRecovery, useRecovery } from "./recovery-store";
import { ui } from "./ui-store";
import { t, tn } from "@openpassword/core";
import { rich } from "@/lib/i18n-rich";

function Method({ title, ok, status, children }: { title: string; ok: boolean; status?: string; children: ReactNode }) {
  return (
    <section className="py-4" aria-label={title}>
      <div className="mb-2 flex items-center justify-between gap-4">
        <h3 className="text-[14px] font-semibold">{title}</h3>
        <Badge variant={ok ? "success" : "warning"}>{status ?? (ok ? t("Set up") : t("Not set up"))}</Badge>
      </div>
      <div className="space-y-2 text-[12.5px] leading-relaxed text-fg2">{children}</div>
    </section>
  );
}

function TestKit() {
  const [secretKey, setSecretKey] = useState("");
  const [password, setPassword] = useState("");
  const [result, setResult] = useState<boolean | null>(null);
  const [busy, setBusy] = useState(false);
  return (
    <form
      className="space-y-3 p-5"
      onSubmit={async (e) => {
        e.preventDefault();
        setBusy(true);
        try {
          setResult(await testEmergencyKit(secretKey, password));
        } catch (err) {
          toastError(err);
        } finally {
          setBusy(false);
        }
      }}
    >
      <p className="text-[13px] text-fg2">{t("Type what's on your printed kit. Nothing is changed and nothing is sent to the server.")}</p>
      <div>
        <Label>{t("Secret Key")}</Label>
        <Input autoFocus value={secretKey} onChange={(e) => (setSecretKey(e.target.value), setResult(null))} placeholder="K2-…" className="font-mono" />
      </div>
      <div>
        <Label>{t("Account password")}</Label>
        <Input type="password" autoComplete="current-password" value={password} onChange={(e) => (setPassword(e.target.value), setResult(null))} />
      </div>
      {result !== null && (
        <p role="status" className={`rounded-md px-3 py-2 text-[13px] ${result ? "bg-success/15" : "bg-danger/10 text-danger"}`}>
          {result ? t("Your kit works: this Secret Key and password open your account.") : t("These don't open your account. Check the Secret Key and password, or download a new kit.")}
        </p>
      )}
      <Button type="submit" variant="primary" className="w-full" loading={busy} disabled={!secretKey || !password}>
        {t("Test")}
      </Button>
    </form>
  );
}

function PasskeyReset({ onDone }: { onDone: () => void }) {
  const me = useVault((s) => s.me)!;
  const account = useVault((s) => s.account)!;
  const min = useVault((s) => s.policies.minPasswordLength);
  const [pw, setPw] = useState("");
  const [pw2, setPw2] = useState("");
  const [secretKey, setSecretKey] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  if (secretKey) {
    const kit = { name: me.name, email: me.email, secretKey, accountName: account.name };
    return (
      <div className="space-y-3 p-5 text-[13px]">
        <p>{t("Your new password is set. Your old Emergency Kit no longer works: save the new one now.")}</p>
        <code className="block break-all rounded-lg bg-card px-3 py-2 font-mono ring-1 ring-line">{secretKey}</code>
        <div className="flex gap-2">
          <Button variant="primary" onClick={() => downloadEmergencyKit(kit)}>
            {t("Download Emergency Kit")}
          </Button>
          <Button onClick={() => printEmergencyKit(kit)}>{t("Print")}</Button>
          <Button onClick={onDone}>{t("Done")}</Button>
        </div>
      </div>
    );
  }
  return (
    <form
      className="space-y-3 p-5"
      onSubmit={async (e) => {
        e.preventDefault();
        setBusy(true);
        try {
          setSecretKey(await resetPasswordWithPasskey(pw));
        } catch (err) {
          toastError(err);
        } finally {
          setBusy(false);
        }
      }}
    >
      <p className="text-[13px] leading-relaxed text-fg2">
        {t("For when you've forgotten your account password. You'll use your passkey, and get a new password, a new Secret Key and a new Emergency Kit. Other devices are signed out.")}
      </p>
      <Input autoFocus type="password" autoComplete="new-password" placeholder={t("New account password")} value={pw} onChange={(e) => setPw(e.target.value)} />
      <Input type="password" autoComplete="new-password" placeholder={t("Confirm password")} value={pw2} onChange={(e) => setPw2(e.target.value)} />
      <Button type="submit" variant="primary" className="w-full" loading={busy} disabled={pw.length < min || pw !== pw2}>
        {t("Continue with Passkey")}
      </Button>
    </form>
  );
}

/** Settings → Recovery: every way back into the account, in one place, with what's set up and a way to test it. */
export function RecoveryTab() {
  const me = useVault((s) => s.me)!;
  const account = useVault((s) => s.account)!;
  const overview = useRecovery((s) => s.overview);
  const [dialog, setDialog] = useState<"kit" | "passkey" | null>(null);
  useEffect(() => {
    void refreshRecovery();
  }, []);
  if (!overview) return <p className="text-[13px] text-fg3">{t("Loading…")}</p>;
  const sso = me.authMethod === "sso";
  const secretKey = knownSecretKey();
  const kit = secretKey ? { name: me.name, email: me.email, secretKey, accountName: account.name } : null;
  const goTo = (settings: "security" | "devices") => ui.set({ settings });

  const testCode = async () => {
    const code = await promptDialog({ title: t("Test your recovery code"), message: t("Type the code from your sheet. It stays on this device."), placeholder: t("Recovery code"), confirmLabel: t("Test") });
    if (!code) return;
    try {
      if (await testRecoveryCode(code)) toast(t("That's your recovery code, and it works"));
      else toastError(t("That isn't your current recovery code. Make a new one if you can't find it."));
    } catch (e) {
      toastError(e);
    }
  };

  return (
    <div className="divide-y divide-line" data-testid="recovery-tab">
      <div className="pb-3 text-[12.5px] leading-relaxed text-fg2">
        {rich(t("Your data is encrypted with keys only you have. <b>Nobody, including the people running this server, can recover it</b> if you lose every way in. Set up more than one."), { b: (c) => <b className="text-fg">{c}</b> })}
      </div>

      {overview.reset.pending && (
        <div className="py-3 text-[13px]">
          <b className="text-danger">{t("A request to erase your data is waiting.")}</b>{" "}
          <Button size="sm" onClick={() => cancelPendingReset().then(refreshRecovery).catch(toastError)}>
            {t("Cancel it")}
          </Button>
        </div>
      )}

      {!sso && (
        <Method title={t("Emergency Kit")} ok={!!kit} status={kit ? t("On this device") : t("Check your copy")}>
          <p>{t("Your sign-in address and Secret Key, with room to write your password. Print it and keep it somewhere safe.")}</p>
          {!kit && <p>{t("This device doesn't have your Secret Key, because you signed in with a passkey.")}</p>}
          <div className="flex flex-wrap gap-2">
            {kit && (
              <>
                <Button size="sm" onClick={() => downloadEmergencyKit(kit)}>
                  {t("Download Kit")}
                </Button>
                <Button size="sm" onClick={() => printEmergencyKit(kit)}>
                  {t("Print")}
                </Button>
              </>
            )}
            <Button size="sm" onClick={() => setDialog("kit")}>
              {t("Test My Kit…")}
            </Button>
          </div>
        </Method>
      )}

      {!sso && overview.recoveryCode.available && (
        <section aria-label={t("Recovery code")}>
          <RecoveryCodeSection />
          {overview.recoveryCode.createdAt && (
            <Button size="sm" className="mb-3" onClick={testCode}>
              {t("Test My Code…")}
            </Button>
          )}
        </section>
      )}

      {overview.passkeys.allowed && (
        <Method title={t("Passkey")} ok={overview.passkeys.count > 0} status={overview.passkeys.count ? tn("{count} set up", "{count} set up", overview.passkeys.count) : undefined}>
          <p>{t("A passkey signs you in without your password or Secret Key, and lets you set a new password if you forget it. Recovering with a recovery code or through an administrator removes passkeys, so add them again afterwards.")}</p>
          <div className="flex flex-wrap gap-2">
            <Button size="sm" onClick={() => goTo("security")}>
              {overview.passkeys.count ? t("Manage Passkeys") : t("Add a Passkey")}
            </Button>
            {overview.passkeys.count > 0 && webauthnSupported() && (
              <>
                <Button size="sm" onClick={() => testPasskey().then((name) => toast(t("“{name}” works", { name }))).catch(toastError)}>
                  {t("Test")}
                </Button>
                <Button size="sm" onClick={() => setDialog("passkey")}>
                  {t("Set New Password…")}
                </Button>
              </>
            )}
          </div>
        </Method>
      )}

      <Method title={t("Trusted devices")} ok={overview.devices > 1} status={tn("{count} signed in", "{count} signed in", overview.devices)}>
        <p>
          {sso ? t("Another of your devices can approve a new one. Keep at least two.") : t("A signed-in device keeps your Secret Key, so it can show it to you again. It can't replace a forgotten password.")}
        </p>
        <Button size="sm" onClick={() => goTo("devices")}>
          {t("Manage Devices")}
        </Button>
      </Method>

      {overview.admin.kind !== "none" && (
        <Method title={t("Administrator recovery")} ok={overview.admin.recoveryKey && overview.admin.admins.length > 0} status={overview.admin.recoveryKey && overview.admin.admins.length ? t("Available") : t("Not available")}>
          {overview.admin.admins.length ? (
            <p>
              {overview.admin.recoveryKey ? t("These people can restore your access from the admin console:") : t("Ask one of these people to open Admin console → Recovery so access can be restored:")}{" "}
              {overview.admin.admins.map((a) => `${a.name} (${a.email})`).join(", ")}.
            </p>
          ) : (
            <p>{t("You're the only administrator, so nobody can recover you this way. Make someone else an owner or administrator.")}</p>
          )}
        </Method>
      )}

      <Method title={t("Emergency contacts")} ok={overview.contacts.ready > 0} status={overview.contacts.ready ? `${overview.contacts.ready} ready` : undefined}>
        {me.state === "active" ? <EmergencyContacts /> : <p>{t("Available once an administrator has confirmed you.")}</p>}
      </Method>

      {overview.twoFactor.on && (
        <Method title={t("Two-factor recovery codes")} ok={overview.twoFactor.recoveryCodesLeft > 2} status={`${overview.twoFactor.recoveryCodesLeft} left`}>
          <p>{t("Use one if you lose your authenticator app or security key.")}</p>
          <Button size="sm" onClick={() => goTo("security")}>
            {t("New Codes")}
          </Button>
        </Method>
      )}

      {overview.reset.enabled && !sso && (
        <div className="py-4 text-[12.5px] leading-relaxed text-fg2">
          {rich(t("<b>Last resort.</b> If every way in is lost, you can <link>start over</link>: after a waiting period of {Math} days your data is permanently erased and you set up again. Signing in during that time cancels it."), { b: (c) => <b className="text-fg">{c}</b>, link: (c) => <Link href="/recover/reset" className="text-link hover:underline">{c}</Link> }, { Math: Math.round(overview.reset.delayHours / 24) })}
        </div>
      )}

      <Modal open={dialog === "kit"} onClose={() => setDialog(null)} title={t("Test your Emergency Kit")} width={440}>
        {dialog === "kit" && <TestKit />}
      </Modal>
      <Modal open={dialog === "passkey"} onClose={() => setDialog(null)} title={t("Set a new password with a passkey")} width={460}>
        {dialog === "passkey" && <PasskeyReset onDone={() => (setDialog(null), void refreshRecovery())} />}
      </Modal>
    </div>
  );
}
