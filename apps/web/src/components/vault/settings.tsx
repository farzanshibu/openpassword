"use client";
import { useEffect, useState } from "react";
import { useRouter } from "next/navigation";
import { LifeBuoy, Copy, Download, Eye, EyeOff, Laptop, LogOut, Palette, Shield, ShieldCheck, Upload, User, FileDown, SlidersHorizontal, Smartphone } from "lucide-react";
import { vaultCan, type DeviceInfo, type DeviceSession, type Vault } from "@openpassword/core";
import { Avatar, Button, Input, Label, SegmentedControl, SelectMenu, Toggle, cx } from "@/components/ui";
import { Skeleton } from "@/components/ui/skeleton";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Badge } from "@/components/ui/badge";
import { Modal, confirmDialog } from "@/components/ui/modal";
import { toast, toastError } from "@/components/ui/toast";
import { StrengthMeter } from "@/components/auth/strength-meter";
import { downloadEmergencyKit } from "@/components/auth/emergency-kit";
import { api } from "@/lib/client";
import { copyText } from "@/lib/clipboard";
import { clearUses, defaultVault, setAccountPrefs, useAccountPrefs, type OpenTo } from "@/lib/account-prefs";
import { setPrefs, usePrefs, type Theme } from "@/lib/prefs";
import { VaultIcon } from "@/components/icons/vault-icon";
import { strengthOf } from "@/lib/strength";
import { DeviceApproval, activeKnown, changePassword, deleteAccount, deviceFor, setOfflineAccess, updateProfile, useVault } from "@/lib/vault";
import { SetupAnotherDevice } from "./setup-device";
import { DesktopSettingsSection } from "@/components/desktop/desktop-settings";
import { RegenerateSecretKey, TwoFactorSection } from "./account-security";
import { PasskeysSection } from "./passkeys";
import { DeviceApprovalDialog } from "./device-approval";
import { RecoveryTab } from "./recovery-settings";
import { StorageSection } from "./storage-section";
import { TravelModeNote, TravelModeSwitch } from "./travel-mode";
import { ui, useUI, type SettingsTab } from "./ui-store";
import { ExportPanel, ImportFlow } from "./import-export";
import { KeyFingerprint } from "@/components/vault/key-fingerprint";
import { msg, t, tn } from "@openpassword/core";
import { counts } from "@/lib/counts";
import { uiLocale } from "@/lib/locale";
import { LanguagePicker } from "@/components/i18n/language-picker";

const TABS: { id: SettingsTab; label: string; icon: typeof User }[] = [
  { id: "account", label: msg("Account"), icon: User },
  { id: "general", label: msg("General"), icon: SlidersHorizontal },
  { id: "security", label: msg("Security"), icon: Shield },
  { id: "recovery", label: msg("Recovery"), icon: LifeBuoy },
  { id: "appearance", label: msg("Appearance"), icon: Palette },
  { id: "watchtower", label: msg("Watchtower"), icon: ShieldCheck },
  { id: "devices", label: msg("Devices"), icon: Laptop },
  { id: "import", label: msg("Import"), icon: Upload },
  { id: "export", label: msg("Export"), icon: FileDown },
];

const ROLE_NAMES = { owner: msg("Owner"), admin: msg("Admin"), member: msg("Member"), guest: msg("Guest") } as const;
const AVATAR_COLORS = ["#4f7cff", "#e5484d", "#30a46c", "#f76b15", "#8e4ec6", "#0091ff", "#d6409f", "#12a594", "#978365", "#6b7280"];

function Row({ title, description, children }: { title: string; description?: string; children: React.ReactNode }) {
  return (
    <div className="flex items-center justify-between gap-6 py-3.5">
      <div className="min-w-0">
        <div className="text-[14px]">{title}</div>
        {description && <div className="mt-0.5 text-[12.5px] text-fg2">{description}</div>}
      </div>
      <div className="shrink-0">{children}</div>
    </div>
  );
}

function AccountTab() {
  const myPublicKey = useVault((s) => s.keys?.publicKeyJwk);
  const router = useRouter();
  const me = useVault((s) => s.me)!;
  const account = useVault((s) => s.account)!;
  const k = activeKnown();
  const [name, setName] = useState(me.name);
  const [showSk, setShowSk] = useState(false);
  const [pw, setPw] = useState({ current: "", next: "", confirm: "" });
  const [busy, setBusy] = useState(false);
  const policies = useVault((s) => s.policies);
  const nextOk = pw.next.length >= policies.minPasswordLength && pw.next === pw.confirm && strengthOf(pw.next).level >= 2;
  return (
    <div>
      <div className="flex items-center gap-4">
        <Avatar name={me.name} color={me.avatarColor} size={60} square />
        <div className="flex-1">
          <Label>{t("Name")}</Label>
          <div className="flex gap-2">
            <Input value={name} onChange={(e) => setName(e.target.value)} />
            <Button disabled={!name.trim() || name === me.name} onClick={() => updateProfile({ name: name.trim() }).then(() => toast(t("Name updated"))).catch(toastError)}>
              {t("Save")}
            </Button>
          </div>
        </div>
      </div>
      <div className="mt-3 flex gap-1.5">
        {AVATAR_COLORS.map((c) => (
          <button key={c} aria-label={t("Avatar color {c}", { c })} onClick={() => updateProfile({ avatarColor: c }).catch(toastError)} className={cx("size-6 rounded-full", me.avatarColor === c && "ring-2 ring-accent ring-offset-2 ring-offset-[var(--bg-elev)]")} style={{ background: c }} />
        ))}
      </div>
      <div className="mt-5 divide-y divide-line">
        <Row title={t("Email")} description={me.email}>
          <span className="text-[12px] text-fg2">{t(ROLE_NAMES[me.role])}</span>
        </Row>
        {account.type !== "individual" && (<>
        <Row title={t("Your public key")} description={t("People you share with can check this fingerprint against the one they see for you.")}>
          {myPublicKey ? <KeyFingerprint publicKey={myPublicKey} className="max-w-[260px]" /> : <span />}
        </Row>
        <Row title={t("Account")} description={`${account.name} · ${account.type === "family" ? t("Family") : t("Teams & Business")}`}>
          <span />
        </Row>
        </>)}
        <StorageSection />
        {me.authMethod === "sso" ? (
          <Row title={t("Sign-in method")} description={t("You sign in with single sign-on. Your account has no account password or Secret Key; each device you use is approved by another of your devices or an administrator.")}>
            <span className="text-[12px] text-fg2">SSO</span>
          </Row>
        ) : k && !k.secretKey ? (
          <Row title={t("Secret Key")} description={t("This device doesn't have your Secret Key, because you signed in with a passkey. It's on your Emergency Kit; sign in with it once to see it here.")}>
            <span className="text-[12px] text-fg2">{t("Not on this device")}</span>
          </Row>
        ) : (<>
        <div className="py-3.5">
          <div className="text-[14px]">{t("Secret Key")}</div>
          <div className="mt-1.5 flex items-center gap-2">
            <code className="flex-1 rounded-md bg-input px-3 py-2 font-mono text-[13px] ring-1 ring-line">{showSk ? k?.secretKey : k ? `${k.secretKey.slice(0, 3)}••••••-••••••-•••••-•••••-•••••-${k.secretKey.slice(-5)}` : ""}</code>
            <Button size="sm" onClick={() => setShowSk(!showSk)} icon={showSk ? <EyeOff size={13} /> : <Eye size={13} />}>
              {showSk ? t("Hide") : t("Show")}
            </Button>
            <Button size="sm" icon={<Copy size={13} />} onClick={() => k && copyText(k.secretKey, t("Secret Key copied"), { sensitive: true })}>
              {t("Copy")}
            </Button>
          </div>
          <div className="mt-3 flex flex-wrap gap-2">
            <Button size="sm" icon={<Download size={13} />} onClick={() => k && downloadEmergencyKit({ name: me.name, email: me.email, secretKey: k.secretKey, accountName: account.name })}>
              {t("Download Emergency Kit")}
            </Button>
            <RegenerateSecretKey />
          </div>
        </div>
        <form
          className="py-3.5"
          onSubmit={async (e) => {
            e.preventDefault();
            setBusy(true);
            try {
              await changePassword(pw.current, pw.next);
              setPw({ current: "", next: "", confirm: "" });
              toast(t("Password changed. Other devices were signed out."));
            } catch (err) {
              toastError(err);
            } finally {
              setBusy(false);
            }
          }}
        >
          <div className="text-[14px]">{t("Change account password")}</div>
          <div className="mt-2 grid gap-2">
            <Input type="password" autoComplete="current-password" placeholder={t("Current password")} value={pw.current} onChange={(e) => setPw({ ...pw, current: e.target.value })} />
            <div>
              <Input type="password" autoComplete="new-password" placeholder={t("New password (at least {minPasswordLength} characters)", { minPasswordLength: policies.minPasswordLength })} value={pw.next} onChange={(e) => setPw({ ...pw, next: e.target.value })} />
              <StrengthMeter password={pw.next} compact />
            </div>
            <Input type="password" autoComplete="new-password" placeholder={t("Confirm new password")} value={pw.confirm} onChange={(e) => setPw({ ...pw, confirm: e.target.value })} />
          </div>
          <Button type="submit" className="mt-3" variant="primary" size="sm" loading={busy} disabled={!pw.current || !nextOk}>
            {t("Change Password")}
          </Button>
        </form>
        </>)}
        <div className="py-3.5">
          <div className="text-[14px] text-danger">{t("Delete account")}</div>
          <div className="mt-0.5 text-[12.5px] text-fg2">{t("Permanently delete your account and your Personal vault. This can't be undone.")}</div>
          <Button
            className="mt-2"
            size="sm"
            variant="danger"
            onClick={async () => {
              const { promptDialog } = await import("@/components/ui/modal");
              const p =
                me.authMethod === "sso"
                  ? (await import("@/components/ui/modal").then((m) => m.confirmDialog({ title: t("Delete your account?"), message: t("This permanently deletes your account and everything in your Personal vault."), confirmLabel: t("Delete Account"), danger: true }))) && "sso"
                  : await promptDialog({ title: t("Delete your account?"), message: t("Enter your account password to permanently delete your account and everything in your Personal vault."), inputType: "password", confirmLabel: t("Delete Account"), danger: true });
              if (!p) return;
              try {
                await deleteAccount(p);
                ui.set({ settings: null });
                router.replace("/signup");
              } catch (e) {
                toastError(e);
              }
            }}
          >
            {t("Delete Account…")}
          </Button>
        </div>
      </div>
    </div>
  );
}

function TravelModeSection() {
  const me = useVault((s) => s.me)!;
  const account = useVault((s) => s.account)!;
  const travelMode = useVault((s) => s.travelMode);
  const canToggle = (account.type === "individual" || me.role === "owner" || me.role === "admin") && !(travelMode && me.travelManaged);
  return (
    <>
      <Row
        title={t("Travel Mode")}
        description={
          canToggle ? travelMode ? t("Vaults that aren't marked “safe for travel” are removed from your devices. Turning Travel Mode off asks you to sign in again.") : t("Removes every vault that isn't marked “safe for travel” from your devices until you turn it off. Mark vaults in their settings.") : travelMode ? t("Travel Mode is on. Ask an owner or administrator to turn it off.") : t("Ask an owner or administrator to turn on Travel Mode before you cross a border.")
        }
      >
        <TravelModeSwitch disabled={!canToggle} />
      </Row>
      <TravelModeNote />
    </>
  );
}

function SecurityTab() {
  const prefs = usePrefs();
  const policies = useVault((s) => s.policies);
  const sso = useVault((s) => s.me?.authMethod === "sso");
  const lockOptions = [1, 2, 5, 10, 15, 30, 60, 240, 480].filter((m) => m <= policies.autoLockMinutes);
  return (
    <div>
      <div className="divide-y divide-line">
        <PasskeysSection />
        <TwoFactorSection />
        <TravelModeSection />
        <Row title={t("Auto-lock after")} description={policies.autoLockMinutes < 1440 ? tn("Lock after this much inactivity. Your account allows at most {count} minute.", "Lock after this much inactivity. Your account allows at most {count} minutes.", policies.autoLockMinutes) : t("Lock after this much inactivity.")}>
          <SelectMenu
            label={t("Auto-lock after")}
            value={Math.min(prefs.autoLockMinutes || policies.autoLockMinutes, policies.autoLockMinutes)}
            options={lockOptions.map((m) => ({ value: m, label: m < 60 ? counts.minute(m) : counts.hour(m / 60) }))}
            onChange={(v) => setPrefs({ autoLockMinutes: v })}
          />
        </Row>
        <Row title={t("Lock when this tab is hidden")} description={t("Lock as soon as you switch to another tab or minimize the window.")}>
          <Toggle checked={prefs.lockOnHidden} onChange={(v) => setPrefs({ lockOnHidden: v })} label={t("Lock when hidden")} />
        </Row>
        {!sso && (
          <Row
            title={t("Offline access")}
            description={t("Keep an encrypted copy of your vaults on this device, so you can unlock and use them when the server can't be reached. Changes you make then are kept on this device, encrypted, and sync once it's back. The copy can only be opened with your account password. Turning this off deletes it.")}
          >
            <Toggle
              checked={prefs.offlineAccess}
              onChange={(v) => {
                try {
                  setOfflineAccess(v); // refused while changes made offline wait to sync
                  toast(v ? t("Offline access is on for this device") : t("Offline copies deleted from this device"));
                } catch (e) {
                  toastError(e);
                }
              }}
              label={t("Offline access")}
            />
          </Row>
        )}
        <Row title={t("Clear clipboard")} description={t("Remove copied passwords and one-time passwords from the clipboard.")}>
          <SelectMenu
            label={t("Clear clipboard")}
            value={prefs.clipboardClearSeconds}
            options={[
              { value: 0, label: t("Never") },
              { value: 30, label: t("After 30 seconds") },
              { value: 90, label: t("After 90 seconds") },
              { value: 120, label: t("After 2 minutes") },
              { value: 300, label: t("After 5 minutes") },
            ]}
            onChange={(v) => setPrefs({ clipboardClearSeconds: v })}
          />
        </Row>
      </div>
      <DesktopSettingsSection />
      <div className="mt-4 rounded-xl bg-card p-4 text-[12.5px] leading-relaxed text-fg2 ring-1 ring-line">
        <div className="mb-1 font-semibold text-fg">{t("How your data is protected")}</div>
        {t("Your account password and 160-bit Secret Key are combined on this device (PBKDF2-SHA256 with 650,000 iterations + HKDF) to unlock your keys. Each vault has its own AES-256-GCM key, shared with people through their X-Wing public keys (hybrid X25519 + ML-KEM-768). You sign in with SRP-6a: the server stores only a verifier and never receives your password, Secret Key or any key that could decrypt your data — so it can't read your items or reset your password.")}
      </div>
    </div>
  );
}

function GeneralTab() {
  const vaults = useVault((s) => s.vaults);
  const prefs = useAccountPrefs((p) => p);
  const addable = vaults.filter((v) => vaultCan(v, "create_items"));
  const option = (v: Vault) => ({ value: v.id, label: v.name, icon: <VaultIcon icon={v.icon} color={v.color} size={16} /> });
  const openVault = prefs.openTo.startsWith("vault:") && !vaults.some((v) => prefs.openTo === `vault:${v.id}`);
  const used = Object.keys(prefs.uses).length;
  return (
    <div className="divide-y divide-line">
      <Row title={t("Save new items in")} description={t("The vault chosen first for new items, imports, and logins and passkeys saved by the desktop app. You can still pick another one each time.")}>
        <SelectMenu label={t("Save new items in")} value={defaultVault()?.id ?? ""} options={addable.map(option)} onChange={(id) => setAccountPrefs(() => ({ defaultVault: id }))} />
      </Row>
      <Row title={t("Open to")} description={t("What you see first after unlocking.")}>
        <SelectMenu<string>
          label={t("Open to")}
          value={openVault ? "all" : prefs.openTo}
          options={[{ value: "last", label: t("Where I left off") }, { value: "all", label: t("All Items") }, { value: "favorites", label: t("Favorites") }, ...vaults.map((v) => ({ ...option(v), value: `vault:${v.id}` }))]}
          onChange={(v) => setAccountPrefs(() => ({ openTo: v as OpenTo }))}
        />
      </Row>
      <Row title={t("Recently used items")} description={t("Used for search suggestions and for sorting by use. Only item ids, counts and times are kept, on this device, until you sign out.")}>
        <Button size="sm" disabled={!used} onClick={() => (clearUses(), toast(t("Recently used items cleared")))}>
          {t("Clear")}
        </Button>
      </Row>
      <p className="pt-3.5 text-[12.5px] text-fg3">{t("These settings are for this account on this device.")}</p>
    </div>
  );
}

function AppearanceTab() {
  const prefs = usePrefs();
  const iconsAllowed = useVault((s) => s.policies.websiteIcons !== false);
  return (
    <div className="divide-y divide-line">
      <Row title={t("Language")} description={t("Dates and numbers follow it too.")}>
        <LanguagePicker />
      </Row>
      <Row title={t("Theme")}>
        <SegmentedControl<Theme> label={t("Theme")} value={prefs.theme} onChange={(theme) => setPrefs({ theme })} options={[{ value: "system", label: t("System") }, { value: "light", label: t("Light") }, { value: "dark", label: t("Dark") }]} />
      </Row>
      <Row title={t("Always show passwords and full credit card numbers")}>
        <Toggle checked={prefs.revealConcealed} onChange={(v) => setPrefs({ revealConcealed: v })} label={t("Always show passwords")} />
      </Row>
      <Row title={t("Show item counts in the sidebar")}>
        <Toggle checked={prefs.showSidebarCounts} onChange={(v) => setPrefs({ showSidebarCounts: v })} label={t("Show item counts")} />
      </Row>
      <Row
        title={t("Show website icons")}
        description={
          iconsAllowed ? t("Logos are downloaded through your OpenPassword server, which then sees the websites' names.") : t("Your administrator has turned off website icons for this account.")
        }
      >
        <Toggle checked={prefs.websiteIcons && iconsAllowed} disabled={!iconsAllowed} onChange={(v) => setPrefs({ websiteIcons: v })} label={t("Show website icons")} />
      </Row>
      <Row title={t("Show “Start here” in the sidebar")}>
        <Toggle checked={!prefs.dismissedStartHere} onChange={(v) => setPrefs({ dismissedStartHere: !v })} label={t("Show Start here")} />
      </Row>
    </div>
  );
}

function WatchtowerTab() {
  const wt = usePrefs((p) => p.watchtower);
  const set = (k: keyof typeof wt, v: boolean) => setPrefs((p) => ({ watchtower: { ...p.watchtower, [k]: v } }));
  return (
    <div className="divide-y divide-line">
      <Row title={t("Check for vulnerable passwords")} description={t("Uses Have I Been Pwned with k-anonymity: only the first 5 characters of each password's SHA-1 hash leave this device.")}>
        <Toggle checked={wt.pwned} onChange={(v) => set("pwned", v)} label={t("Check for vulnerable passwords")} />
      </Row>
      <Row title={t("Check for compromised websites")} description={t("Compares your logins with public breach reports (downloaded through your server).")}>
        <Toggle checked={wt.breaches} onChange={(v) => set("breaches", v)} label={t("Check for compromised websites")} />
      </Row>
      <Row title={t("Check for two-factor authentication")} description={t("Uses a built-in list of websites that support one-time passwords.")}>
        <Toggle checked={wt.twoFactor} onChange={(v) => set("twoFactor", v)} label={t("Check for two-factor authentication")} />
      </Row>
      <Row title={t("Check for unsecured websites")} description={t("Warns about logins that use http:// addresses.")}>
        <Toggle checked={wt.unsecured} onChange={(v) => set("unsecured", v)} label={t("Check for unsecured websites")} />
      </Row>
    </div>
  );
}

function TrustedDevices() {
  const me = useVault((s) => s.me)!;
  const [list, setList] = useState<DeviceInfo[] | null>(null);
  const [approving, setApproving] = useState<DeviceInfo | null>(null);
  const load = () => api.devices().then(setList).catch(toastError);
  useEffect(() => {
    if (me.authMethod === "sso") load();
  }, [me.authMethod]);
  if (me.authMethod !== "sso" || !list) return null;
  return (
    <div className="mb-6">
      <p className="mb-3 text-[12.5px] text-fg2">{t("Trusted devices can unlock your account with single sign-on. Approve new devices from here.")}</p>
      <div className="divide-y divide-line rounded-xl bg-card ring-1 ring-line">
        {list.map((d) => (
          <div key={d.id} className="flex items-center gap-3 px-4 py-3">
            <Laptop size={18} className="text-fg2" />
            <div className="min-w-0 flex-1">
              <div className="text-[13.5px] font-medium">
                {d.name}
                {d.id === deviceFor(me.email)?.deviceId && <Badge variant="success" className="ml-2">{t("This device")}</Badge>}
              </div>
              <div className="text-[12px] text-fg2">{d.state === "trusted" ? d.lastUsedAt ? t("Trusted · last used {date}", { date: new Date(d.lastUsedAt).toLocaleString(uiLocale()) }) : t("Trusted · never used") : d.state === "pending" ? t("Waiting for approval") : t("Approved, finishing setup")}</div>
            </div>
            {d.state === "pending" && (
              <Button size="sm" variant="primary" onClick={() => setApproving(d)}>
                {t("Approve…")}
              </Button>
            )}
            {d.id !== deviceFor(me.email)?.deviceId && (
              <Button
                size="sm"
                onClick={async () => {
                  if (d.state !== "pending" && !(await confirmDialog({ title: t("Remove {name}?", { name: d.name }), message: t("It's signed out and can't unlock your account any more; it deletes its device key the next time it connects."), confirmLabel: t("Remove"), danger: true }))) return;
                  api.removeDevice(d.id).then(load).then(() => toast(d.state === "pending" ? t("Request denied") : t("Device removed"))).catch(toastError);
                }}
              >
                {d.state === "pending" ? t("Deny") : t("Remove")}
              </Button>
            )}
          </div>
        ))}
      </div>
      {approving && <DeviceApprovalDialog device={approving} approval={() => DeviceApproval.own(approving)} onClose={() => (setApproving(null), void load())} />}
    </div>
  );
}

function DevicesTab() {
  const [list, setList] = useState<DeviceSession[] | null>(null);
  const load = () => api.sessions().then(setList).catch(toastError);
  useEffect(() => {
    load();
  }, []);
  if (!list)
    return (
      <div className="flex flex-col gap-3" aria-busy="true" aria-label={t("Loading devices")}>
        <Skeleton className="h-24 rounded-xl" />
        <Skeleton className="h-4 w-64" />
        <div className="divide-y divide-line rounded-xl bg-card ring-1 ring-line">
          {[0, 1].map((i) => (
            <div key={i} className="flex items-center gap-3 px-4 py-3">
              <Skeleton className="size-5 rounded" />
              <div className="flex flex-1 flex-col gap-1.5">
                <Skeleton className="h-3.5 w-40" />
                <Skeleton className="h-3 w-56" />
              </div>
            </div>
          ))}
        </div>
      </div>
    );
  return (
    <div>
      <SetupAnotherDevice />
      <TrustedDevices />
      <p className="mb-3 text-[12.5px] text-fg2">{t("Devices and browsers where your account is signed in.")}</p>
      <div className="divide-y divide-line rounded-xl bg-card ring-1 ring-line">
        {list.map((s) => (
          <div key={s.id} className="flex items-center gap-3 px-4 py-3">
            {/iOS|Android/.test(s.deviceName) ? <Smartphone size={18} className="text-fg2" /> : <Laptop size={18} className="text-fg2" />}
            <div className="min-w-0 flex-1">
              <div className="text-[13.5px] font-medium">
                {s.deviceName} {s.current && <Badge variant="success" className="ml-1">{t("This device")}</Badge>}
              </div>
              <div className="text-[12px] text-fg2">
                {t("Last active {date}", { date: new Date(s.lastSeenAt).toLocaleString(uiLocale()) })} {s.ip ? `· ${s.ip}` : ""}
              </div>
            </div>
            {!s.current && (
              <>
                <Button size="sm" icon={<LogOut size={13} />} onClick={() => api.revokeSession(s.id).then(load).then(() => toast(t("Signed out"))).catch(toastError)}>
                  {t("Sign out")}
                </Button>
                <Button
                  size="sm"
                  variant="ghost"
                  className="text-danger"
                  onClick={async () => {
                    const ok = await confirmDialog({
                      title: t("Remove {deviceName}?", { deviceName: s.deviceName }),
                      message: t("It's signed out now, and the next time it connects it deletes everything it keeps for your account (offline copy, saved Secret Key). If you lost it, also regenerate your Secret Key in Settings → Account."),
                      confirmLabel: t("Remove Device"),
                      danger: true,
                    });
                    if (ok) api.revokeSession(s.id, true).then(load).then(() => toast(t("Device removed"))).catch(toastError);
                  }}
                >
                  {t("Remove…")}
                </Button>
              </>
            )}
          </div>
        ))}
      </div>
    </div>
  );
}

function ImportTab() {
  return <ImportFlow />;
}

function ExportTab() {
  return <ExportPanel />;
}

export function SettingsDialog() {
  const tab = useUI((s) => s.settings);
  // the last tab stays rendered while the dialog animates out
  const [shown, setShown] = useState<SettingsTab>("account");
  if (tab && tab !== shown) setShown(tab);
  const close = () => ui.set({ settings: null });
  const current = tab ?? shown;
  return (
    <Modal open={!!tab} onClose={close} title={t("Settings")} width={820}>
      <Tabs
        orientation="vertical"
        value={current}
        onValueChange={(v) => v && ui.set({ settings: v as SettingsTab })}
        className="flex min-h-[520px] flex-col gap-0 sm:h-[min(640px,calc(100dvh-10rem))] sm:min-h-0 sm:flex-row"
      >
        <TabsList
          variant="line"
          aria-label={t("Settings")}
          className="h-auto w-full shrink-0 flex-row justify-start gap-0.5 overflow-x-auto rounded-none border-b border-line p-2 sm:h-auto sm:w-48 sm:flex-col sm:items-stretch sm:border-r sm:border-b-0"
        >
          {TABS.map((t_) => (
            <TabsTrigger
              key={t_.id}
              value={t_.id}
              className="h-auto flex-none justify-start gap-2.5 rounded-md border-0 px-3 py-2 text-left text-[13.5px] font-normal text-fg after:hidden hover:bg-hover data-[selected]:bg-sel data-[selected]:font-medium dark:text-fg dark:data-[selected]:bg-sel [&_svg]:text-fg2"
            >
              <t_.icon size={15} />
              {t(t_.label)}
            </TabsTrigger>
          ))}
        </TabsList>
        {TABS.map((t_) => (
          <TabsContent key={t_.id} value={t_.id} className="min-h-0 min-w-0 flex-1 p-6 text-[14px] sm:overflow-y-auto">
            <h2 className="mb-4 text-[18px] font-semibold">{t(t_.label)}</h2>
            {current === t_.id && (
              <div className="animate-fade">
                {t_.id === "account" && <AccountTab />}
                {t_.id === "general" && <GeneralTab />}
                {t_.id === "security" && <SecurityTab />}
                {t_.id === "recovery" && <RecoveryTab />}
                {t_.id === "appearance" && <AppearanceTab />}
                {t_.id === "watchtower" && <WatchtowerTab />}
                {t_.id === "devices" && <DevicesTab />}
                {t_.id === "import" && <ImportTab />}
                {t_.id === "export" && <ExportTab />}
              </div>
            )}
          </TabsContent>
        ))}
      </Tabs>
    </Modal>
  );
}
