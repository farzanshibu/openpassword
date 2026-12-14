"use client";
import { useEffect, useState } from "react";
import { Copy, Download, KeyRound, LifeBuoy, Printer, RefreshCw, ShieldCheck, Smartphone } from "lucide-react";
import type { MfaMethods, RecoveryCodeStatus, SecurityKeyInfo } from "@openpassword/core";
import { Button, Input, Label, SegmentedControl } from "@/components/ui";
import { Badge } from "@/components/ui/badge";
import { Modal, confirmDialog, promptDialog } from "@/components/ui/modal";
import { toast, toastError } from "@/components/ui/toast";
import { downloadEmergencyKit, printEmergencyKit } from "@/components/auth/emergency-kit";
import { downloadRecoverySheet, printRecoverySheet } from "@/components/auth/recovery-sheet";
import { api } from "@/lib/client";
import { copyText } from "@/lib/clipboard";
import { addSecurityKey, newMfaRecoveryCodesWithPassword, recoveryCodeInfo, removeRecoveryCode, removeSecurityKey, renameSecurityKey, setUpRecoveryCode, listSecurityKeys } from "@/lib/account-security";
import { FriendlyError, refreshMe, regenerateSecretKey, useVault } from "@/lib/vault";
import { webauthnSupported } from "@/lib/webauthn";
import { MfaSetupPanel } from "./mfa-setup";
import { msg, t, tn } from "@openpassword/core";
import { rich } from "@/lib/i18n-rich";
import { uiLocale } from "@/lib/locale";

const fmt = (t_: number | null) => (t_ ? new Date(t_).toLocaleDateString(uiLocale(), { dateStyle: "medium" }) : "never");

function CodesPanel({ codes, title, onDone }: { codes: string[]; title: string; onDone: () => void }) {
  return (
    <div className="mt-3 rounded-xl bg-card p-4 ring-1 ring-line">
      <p className="text-[12.5px] text-fg2">{title}</p>
      <div className="mt-2 grid grid-cols-2 gap-1 font-mono text-[13px]" data-testid="mfa-recovery-codes">
        {codes.map((c) => (
          <span key={c}>{c}</span>
        ))}
      </div>
      <div className="mt-3 flex gap-2">
        <Button size="sm" icon={<Copy size={13} />} onClick={() => copyText(codes.join("\n"), t("Recovery codes copied"), { sensitive: true })}>
          {t("Copy")}
        </Button>
        <Button size="sm" variant="primary" onClick={onDone}>
          {t("Done")}
        </Button>
      </div>
    </div>
  );
}

// ───────────────────────────── two-factor authentication ─────────────────────────────

/** Settings → Security: authenticator app, security keys and two-factor recovery codes. */
export function TwoFactorSection() {
  const me = useVault((s) => s.me)!;
  const policies = useVault((s) => s.policies);
  const [methods, setMethods] = useState<MfaMethods | null>(null);
  const [keys, setKeys] = useState<SecurityKeyInfo[]>([]);
  const [mode, setMode] = useState<"idle" | "setup" | "disable" | "codes">("idle");
  const [code, setCode] = useState("");
  const [codes, setCodes] = useState<{ list: string[]; title: string } | null>(null);
  const [busy, setBusy] = useState(false);

  const load = () =>
    Promise.all([api.me(), listSecurityKeys()])
      .then(([info, list]) => {
        setMethods(info.mfa ?? { totp: info.user.mfaEnabled, securityKeys: 0 });
        setKeys(list);
      })
      .catch(toastError);
  useEffect(() => {
    if (me.authMethod !== "sso") void load();
  }, [me.authMethod]);
  if (me.authMethod === "sso" || !methods) return null;
  const on = methods.totp || methods.securityKeys > 0;
  const lastMethod = (methods.totp ? 1 : 0) + methods.securityKeys <= 1;

  const addKey = async () => {
    const name = await promptDialog({ title: t("Add a security key"), message: t("Give it a name you'll recognize, like “YubiKey on keyring”. Then insert or touch the key when your browser asks."), placeholder: t("Security key"), initial: keys.length ? `${t("Security key")} ${keys.length + 1}` : t("Security key"), confirmLabel: t("Continue") });
    if (name === null) return;
    setBusy(true);
    try {
      const r = await addSecurityKey(name.trim() || t("Security key"));
      toast(t("{name} added", { name: r.key.name }));
      if (r.recoveryCodes) setCodes({ list: r.recoveryCodes, title: t("Two-factor authentication is on. Save these recovery codes: each one signs you in once if you lose your security keys. They won't be shown again.") });
      await load();
    } catch (e) {
      toastError(e);
    } finally {
      setBusy(false);
    }
  };
  const removeKey = async (k: SecurityKeyInfo) => {
    const pw = await promptDialog({ title: t("Remove {name}?", { name: k.name }), message: lastMethod ? t("This is your only second factor: two-factor authentication turns off. Enter your account password to continue.") : t("Enter your account password to remove this security key."), inputType: "password", confirmLabel: t("Remove"), danger: true });
    if (!pw) return;
    try {
      await removeSecurityKey(k.id, pw);
      toast(t("{name} removed", { name: k.name }));
      await load();
    } catch (e) {
      toastError(e);
    }
  };
  const rename = async (k: SecurityKeyInfo) => {
    const name = await promptDialog({ title: t("Rename security key"), initial: k.name, confirmLabel: t("Save") });
    if (!name?.trim()) return;
    await renameSecurityKey(k.id, name.trim()).then(load).catch(toastError);
  };
  const newCodes = async () => {
    if (methods.totp) return setMode("codes");
    const pw = await promptDialog({ title: t("New two-factor recovery codes"), message: t("Your old recovery codes stop working. Enter your account password to continue."), inputType: "password", confirmLabel: t("Create Codes") });
    if (!pw) return;
    try {
      setCodes({ list: await newMfaRecoveryCodesWithPassword(pw), title: t("Your old recovery codes no longer work. Save these:") });
    } catch (e) {
      toastError(e);
    }
  };
  const confirmWithCode = async () => {
    try {
      if (mode === "disable") {
        await api.mfaDisable(code);
        toast(methods.securityKeys ? t("Authenticator app removed") : t("Two-factor authentication is off"));
        setMode("idle");
      } else {
        setCodes({ list: (await api.mfaRecoveryCodes(code)).recoveryCodes, title: t("Your old recovery codes no longer work. Save these:") });
        setMode("idle");
      }
      setCode("");
      await refreshMe();
      await load();
    } catch (e) {
      toastError(e);
    }
  };

  return (
    <div className="py-3.5" data-testid="two-factor">
      <div className="flex items-center justify-between gap-6">
        <div>
          <div className="text-[14px]">{t("Two-factor authentication")}</div>
          <div className="mt-0.5 text-[12.5px] text-fg2">
            {methods.duo ? t("Your organisation uses Duo: you confirm each sign-in with it. Methods set up here aren't asked for while that's on.") : on ? t("On. When you sign in on a new device you'll also use a security key or a code from your authenticator app.") : t("Also require a security key or a code from an authenticator app when you sign in, in addition to your password and Secret Key.")}
          </div>
        </div>
        {on || methods.duo ? <Badge variant="success">{t("On")}</Badge> : <Badge variant="secondary">{t("Off")}</Badge>}
      </div>

      <div className="mt-3 divide-y divide-line rounded-xl bg-card ring-1 ring-line">
        <div className="flex items-center gap-3 px-4 py-3">
          <Smartphone size={18} className="shrink-0 text-fg2" />
          <div className="min-w-0 flex-1">
            <div className="text-[13.5px] font-medium">{t("Authenticator app")}</div>
            <div className="text-[12px] text-fg2">{methods.totp ? t("Set up") : t("Codes from an app like OpenPassword, Google Authenticator or Authy.")}</div>
          </div>
          {methods.totp ? (
            !(lastMethod && policies.requireTwoFactor) && mode === "idle" && (
              <Button size="sm" variant="ghost" className="text-danger" onClick={() => setMode("disable")}>
                {t("Remove")}
              </Button>
            )
          ) : (
            mode === "idle" && (
              <Button size="sm" onClick={() => setMode("setup")}>
                {t("Set Up")}
              </Button>
            )
          )}
        </div>
        {mode === "setup" && (
          <div className="px-4 py-4">
            <MfaSetupPanel
              onDone={() => {
                setMode("idle");
                void load();
              }}
            />
          </div>
        )}
        <div className="px-4 py-3">
          <div className="flex items-center gap-3">
            <KeyRound size={18} className="shrink-0 text-fg2" />
            <div className="min-w-0 flex-1">
              <div className="text-[13.5px] font-medium">{t("Security keys")}</div>
              <div className="text-[12px] text-fg2">{t("Hardware keys (YubiKey, Titan…) or a passkey on this device. They can't be phished.")}</div>
            </div>
            <Button size="sm" loading={busy} disabled={!webauthnSupported()} onClick={addKey} title={webauthnSupported() ? undefined : t("This browser doesn't support security keys")}>
              {t("Add Security Key")}
            </Button>
          </div>
          {keys.length > 0 && (
            <ul className="mt-3 space-y-1.5" aria-label={t("Security keys")}>
              {keys.map((k) => (
                <li key={k.id} className="flex items-center gap-2 rounded-lg bg-input px-3 py-2 text-[13px] ring-1 ring-line">
                  <span className="min-w-0 flex-1 truncate">
                    <span className="font-medium">{k.name}</span>
                    {k.synced && <Badge variant="secondary" className="ml-2">{t("Passkey")}</Badge>}
                    <span className="block text-[11.5px] text-fg2">
                      {t("Added {fmt} · last used {fmt2}", { fmt: fmt(k.createdAt), fmt2: fmt(k.lastUsedAt) })}
                    </span>
                  </span>
                  <Button size="sm" variant="ghost" onClick={() => rename(k)}>
                    {t("Rename")}
                  </Button>
                  {!(lastMethod && policies.requireTwoFactor) && (
                    <Button size="sm" variant="ghost" className="text-danger" onClick={() => removeKey(k)}>
                      {t("Remove")}
                    </Button>
                  )}
                </li>
              ))}
            </ul>
          )}
        </div>
        {on && (
          <div className="flex items-center gap-3 px-4 py-3">
            <LifeBuoy size={18} className="shrink-0 text-fg2" />
            <div className="min-w-0 flex-1">
              <div className="text-[13.5px] font-medium">{t("Two-factor recovery codes")}</div>
              <div className="text-[12px] text-fg2">{t("Single-use codes for when you don't have your second factor.")}</div>
            </div>
            {mode === "idle" && (
              <Button size="sm" onClick={newCodes}>
                {t("New Codes")}
              </Button>
            )}
          </div>
        )}
      </div>

      {(mode === "disable" || mode === "codes") && (
        <form
          className="mt-3 flex gap-2"
          onSubmit={(e) => {
            e.preventDefault();
            void confirmWithCode();
          }}
        >
          <Input autoFocus inputMode="numeric" placeholder={t("Code from your app")} aria-label={t("Code from your app")} className="max-w-[180px] font-mono" value={code} onChange={(e) => setCode(e.target.value.replace(/\D/g, "").slice(0, 6))} />
          <Button type="submit" size="md" variant={mode === "disable" ? "danger" : "primary"} disabled={code.length !== 6}>
            {mode === "disable" ? t("Remove App") : t("Create Codes")}
          </Button>
          <Button type="button" onClick={() => setMode("idle")}>
            {t("Cancel")}
          </Button>
        </form>
      )}
      {codes && <CodesPanel codes={codes.list} title={codes.title} onDone={() => setCodes(null)} />}
    </div>
  );
}

// ───────────────────────────── recovery code ─────────────────────────────

const DELAYS = [
  { value: "0", label: msg("No wait") },
  { value: "24", label: msg("24 hours") },
  { value: "72", label: msg("72 hours") },
] as const;

/** Settings → Security (individual and family accounts): a recovery code for when the password and Secret Key are lost. */
export function RecoveryCodeSection() {
  const me = useVault((s) => s.me)!;
  const account = useVault((s) => s.account)!;
  const [info, setInfo] = useState<{ available: boolean; code: RecoveryCodeStatus | null } | null>(null);
  const [setup, setSetup] = useState(false);
  const load = () => recoveryCodeInfo().then(setInfo).catch(toastError);
  useEffect(() => {
    if (me.authMethod !== "sso") void load();
  }, [me.authMethod]);
  if (me.authMethod === "sso" || !info) return null;
  if (!info.available) {
    return account.type === "business" ? (
      <div className="py-3.5">
        <div className="text-[14px]">{t("Account recovery")}</div>
        <div className="mt-0.5 text-[12.5px] text-fg2">{t("If you lose your password or Secret Key, an owner or administrator of {name} can recover your account.", { name: account.name })}</div>
      </div>
    ) : null;
  }
  const c = info.code;
  const turnOff = async () => {
    const pw = await promptDialog({ title: t("Turn off your recovery code?"), message: t("Without it, losing your password or Secret Key means losing your data. Enter your account password to continue."), inputType: "password", confirmLabel: t("Turn Off"), danger: true });
    if (!pw) return;
    try {
      await removeRecoveryCode(pw);
      toast(t("Recovery code turned off"));
      await load();
    } catch (e) {
      toastError(e);
    }
  };
  return (
    <div className="py-3.5" data-testid="recovery-code">
      <div className="flex items-center justify-between gap-6">
        <div className="min-w-0">
          <div className="text-[14px]">{t("Recovery code")}</div>
          <div className="mt-0.5 text-[12.5px] text-fg2">
            {c
            ? [t("Created {date}", { date: fmt(c.createdAt) }), c.lastUsedAt ? t("last used {date}", { date: fmt(c.lastUsedAt) }) : "", c.delayHours ? tn("waits {count} hour before it can reset your account", "waits {count} hours before it can reset your account", c.delayHours) : ""].filter(Boolean).join(" · ")
            : t("If you lose your password or Secret Key, a recovery code and your email inbox let you set new ones. Without one, nobody can recover your account.")}
          </div>
        </div>
        {c ? <Badge variant="success">{t("On")}</Badge> : <Badge variant="warning">{t("Not set up")}</Badge>}
      </div>
      <div className="mt-3 flex gap-2">
        <Button size="sm" variant={c ? "secondary" : "primary"} icon={c ? <RefreshCw size={13} /> : <LifeBuoy size={13} />} onClick={() => setSetup(true)}>
          {c ? t("Replace Code…") : t("Create Recovery Code…")}
        </Button>
        {c && (
          <Button size="sm" variant="ghost" className="text-danger" onClick={turnOff}>
            {t("Turn Off")}
          </Button>
        )}
      </div>
      {setup && <RecoveryCodeSetup replacing={!!c} onClose={() => (setSetup(false), void load())} />}
    </div>
  );
}

function RecoveryCodeSetup({ replacing, onClose }: { replacing: boolean; onClose: () => void }) {
  const me = useVault((s) => s.me)!;
  const account = useVault((s) => s.account)!;
  const [step, setStep] = useState<"intro" | "show" | "confirm">("intro");
  const [pw, setPw] = useState("");
  const [delay, setDelay] = useState<"0" | "24" | "72">("0");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [code, setCode] = useState("");
  const [check, setCheck] = useState("");
  const [checkGroup] = useState(() => 2 + Math.floor(Math.random() * 6));
  const sheet = { name: me.name, email: me.email, accountName: account.name, code, delayHours: Number(delay) };

  const create = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const r = await setUpRecoveryCode(pw, Number(delay));
      setCode(r.code);
      setPw("");
      setStep("show");
    } catch (err) {
      setError(err instanceof FriendlyError ? err.message : t("Couldn't create a recovery code."));
    } finally {
      setBusy(false);
    }
  };
  const expected = code.split("-")[checkGroup - 1] ?? "";
  const close = async () => {
    if (step !== "intro" && step !== "confirm") {
      if (!(await confirmDialog({ title: t("Close without saving the code?"), message: t("The code is only shown now. If you close this without saving it, replace it again later."), confirmLabel: t("Close") }))) return;
    }
    onClose();
  };

  return (
    <Modal open onClose={close} title={replacing ? t("Replace recovery code") : t("Set up a recovery code")} width={560}>
      <div className="p-6 text-[13.5px] leading-relaxed">
        {step === "intro" && (
          <form onSubmit={create}>
            <p className="text-fg2">
              {rich(me.mfaEnabled
              ? t("A recovery code lets you set a new account password and Secret Key if you lose them. Using it also needs access to <b>{email}</b> and your second factor, and anyone signing in to your account cancels it.")
              : t("A recovery code lets you set a new account password and Secret Key if you lose them. Using it also needs access to <b>{email}</b>, and anyone signing in to your account cancels it."), { b: (c) => <b className="text-fg">{c}</b> }, { email: me.email })}
            {replacing && <> {t("Your current recovery code stops working.")}</>}
            </p>
            <div className="mt-5">
              <Label>{t("Before the code can reset your account, wait")}</Label>
              <SegmentedControl label={t("Recovery delay")} value={delay} onChange={setDelay} options={DELAYS.map((d) => ({ value: d.value, label: t(d.label) }))} />
              <p className="mt-1.5 text-[12px] text-fg2">
                {delay === "0" ? t("Recover right away (after the email check).") : t("After the email check, the recovery waits {delay} hours and emails you. Signing in during that time cancels it — useful if someone else might find the code.", { delay })}
              </p>
            </div>
            <div className="mt-5">
              <Label htmlFor="rc-pw">{t("Account password")}</Label>
              <Input id="rc-pw" type="password" autoComplete="current-password" value={pw} onChange={(e) => setPw(e.target.value)} />
            </div>
            {error && <p className="mt-2 text-[13px] text-danger" role="alert">{error}</p>}
            <div className="mt-5 flex justify-end gap-2">
              <Button type="button" onClick={onClose}>
                {t("Cancel")}
              </Button>
              <Button type="submit" variant="primary" loading={busy} disabled={!pw}>
                {t("Create Recovery Code")}
              </Button>
            </div>
          </form>
        )}
        {step === "show" && (
          <div>
            <p className="text-fg2">{t("This is your recovery code. It's shown only now: print it or save it somewhere safe and offline, apart from your Emergency Kit.")}</p>
            <div className="mt-4 grid grid-cols-3 gap-x-4 gap-y-1.5 rounded-xl bg-input p-4 text-center font-mono text-[15px] tracking-wide ring-1 ring-line" data-testid="recovery-code-value">
              {code.split("-").map((g, i) => (
                <span key={i}>{g}</span>
              ))}
            </div>
            <div className="mt-3 flex flex-wrap gap-2">
              <Button size="sm" icon={<Printer size={13} />} onClick={() => printRecoverySheet(sheet).then((ok) => ok || toast(t("Allow pop-ups to print, or download the sheet instead"), { icon: "error" }))}>
                {t("Print")}
              </Button>
              <Button size="sm" icon={<Download size={13} />} onClick={() => void downloadRecoverySheet(sheet)}>
                {t("Download Sheet")}
              </Button>
              <Button size="sm" icon={<Copy size={13} />} onClick={() => copyText(code, t("Recovery code copied"), { sensitive: true })}>
                {t("Copy")}
              </Button>
            </div>
            <div className="mt-5 flex justify-end">
              <Button variant="primary" onClick={() => setStep("confirm")}>
                {t("I Saved It")}
              </Button>
            </div>
          </div>
        )}
        {step === "confirm" && (
          <form
            onSubmit={(e) => {
              e.preventDefault();
              if (check.toUpperCase().replace(/[^0-9A-Z]/g, "") !== expected) return setError(t("That doesn't match. Check the code you saved."));
              toast(t("Recovery code saved"));
              onClose();
            }}
          >
            <p className="text-fg2">{t("To check you saved it, type group {checkGroup} of your recovery code (the {value} block of 6 characters).", { checkGroup, value: t(["", msg("first"), msg("second"), msg("third"), msg("fourth"), msg("fifth"), msg("sixth"), msg("seventh"), msg("eighth"), msg("ninth")][checkGroup]) })}</p>
            <Input autoFocus aria-label={t("Group {checkGroup}", { checkGroup })} className="mt-3 max-w-[200px] font-mono uppercase tracking-widest" value={check} onChange={(e) => (setCheck(e.target.value), setError(null))} />
            {error && <p className="mt-2 text-[13px] text-danger" role="alert">{error}</p>}
            <div className="mt-5 flex justify-end gap-2">
              <Button type="button" onClick={() => (setStep("show"), setError(null))}>
                {t("Show Code Again")}
              </Button>
              <Button type="submit" variant="primary" disabled={check.replace(/[^0-9A-Za-z]/g, "").length !== 6}>
                {t("Done")}
              </Button>
            </div>
          </form>
        )}
      </div>
    </Modal>
  );
}

// ───────────────────────────── Secret Key regeneration ─────────────────────────────

/** Settings → Account: replace the Secret Key (lost device or Emergency Kit), then save the new Emergency Kit. */
export function RegenerateSecretKey() {
  const me = useVault((s) => s.me)!;
  const account = useVault((s) => s.account)!;
  const [open, setOpen] = useState(false);
  const [pw, setPw] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [sk, setSk] = useState<string | null>(null);
  const [saved, setSaved] = useState(false);
  const kit = sk ? { name: me.name, email: me.email, secretKey: sk, accountName: account.name } : null;
  const close = () => {
    if (sk && !saved) return;
    setOpen(false);
    setSk(null);
    setPw("");
    setSaved(false);
    setError(null);
  };
  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      setSk(await regenerateSecretKey(pw));
      setPw("");
    } catch (err) {
      setError(err instanceof FriendlyError ? err.message : t("Couldn't replace the Secret Key."));
    } finally {
      setBusy(false);
    }
  };
  return (
    <>
      <Button size="sm" variant="ghost" icon={<RefreshCw size={13} />} onClick={() => setOpen(true)}>
        {t("Regenerate Secret Key…")}
      </Button>
      <Modal open={open} onClose={close} title={t("Regenerate Secret Key")} width={520} dismissable={!sk || saved}>
        <div className="p-6 text-[13.5px] leading-relaxed">
          {!kit ? (
            <form onSubmit={submit}>
              <p className="text-fg2">{t("Do this if you lost a device or your Emergency Kit. A new Secret Key is made on this device and:")}</p>
              <ul className="mt-2 list-disc space-y-1 pl-5 text-fg2">
                <li>{t("your old Secret Key and Emergency Kit stop working,")}</li>
                <li>{t("every other device is signed out and deletes its offline copy the next time it connects,")}</li>
                <li>{t("you'll need the new Emergency Kit to sign in on any other device.")}</li>
              </ul>
              <div className="mt-5">
                <Label htmlFor="sk-pw">{t("Account password")}</Label>
                <Input id="sk-pw" type="password" autoComplete="current-password" value={pw} onChange={(e) => setPw(e.target.value)} autoFocus />
              </div>
              {error && <p className="mt-2 text-[13px] text-danger" role="alert">{error}</p>}
              <div className="mt-5 flex justify-end gap-2">
                <Button type="button" onClick={close}>
                  {t("Cancel")}
                </Button>
                <Button type="submit" variant="danger" loading={busy} disabled={!pw}>
                  {t("Regenerate Secret Key")}
                </Button>
              </div>
            </form>
          ) : (
            <div>
              <div className="flex items-center gap-2 text-success">
                <ShieldCheck size={18} />
                <span className="font-semibold">{t("Your new Secret Key")}</span>
              </div>
              <code className="mt-3 block rounded-md bg-input px-3 py-2.5 font-mono text-[14px] ring-1 ring-line" data-testid="new-secret-key">
                {kit.secretKey}
              </code>
              <p className="mt-3 text-fg2">{t("Save your new Emergency Kit now. Other devices were signed out and need it to sign in again.")}</p>
              <div className="mt-3 flex flex-wrap gap-2">
                <Button size="sm" variant="primary" icon={<Download size={13} />} onClick={() => (downloadEmergencyKit(kit), setSaved(true))}>
                  {t("Download Emergency Kit")}
                </Button>
                <Button size="sm" icon={<Printer size={13} />} onClick={() => (printEmergencyKit(kit) ? setSaved(true) : toast(t("Allow pop-ups to print, or download the kit instead"), { icon: "error" }))}>
                  {t("Print")}
                </Button>
              </div>
              <div className="mt-5 flex justify-end">
                <Button onClick={() => (setSaved(true), setOpen(false), setSk(null))} disabled={!saved}>
                  {t("Done")}
                </Button>
              </div>
            </div>
          )}
        </div>
      </Modal>
    </>
  );
}
