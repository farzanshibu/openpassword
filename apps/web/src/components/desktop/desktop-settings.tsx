"use client";
import { useEffect, useState } from "react";
import { Fingerprint, Keyboard, MonitorSmartphone } from "lucide-react";
import { rawSymKey, toB64 } from "@openpassword/core";
import { Button, Kbd, Toggle } from "@/components/ui";
import { toast, toastError } from "@/components/ui/toast";
import { biometricName } from "./biometric";
import { desktopBridge, type AccessibilityStatus, type AutofillStatus, type BiometricStatus, type DesktopSettings } from "@/lib/desktop";
import { disableAutofill, enableAutofill } from "./autofill";
import { useVault } from "@/lib/vault";
import { t } from "@openpassword/core";

function Row({ title, description, children }: { title: string; description?: React.ReactNode; children: React.ReactNode }) {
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

const mac = () => desktopBridge()?.platform === "darwin";

/** Electron accelerator → keys to show, e.g. CommandOrControl+Shift+Space → ⌘ ⇧ Space */
function shortcutKeys(accel: string): string[] {
  return accel.split("+").map((p) => {
    const k = p.toLowerCase();
    if (k === "commandorcontrol" || k === "cmdorctrl") return mac() ? "⌘" : "Ctrl";
    if (k === "command" || k === "cmd") return "⌘";
    if (k === "control" || k === "ctrl") return mac() ? "⌃" : "Ctrl";
    if (k === "alt" || k === "option") return mac() ? "⌥" : "Alt";
    if (k === "shift") return mac() ? "⇧" : "Shift";
    if (k === "super" || k === "meta") return mac() ? "⌘" : "Super";
    return p;
  });
}

/** A key press → Electron accelerator; null while only modifiers are held. */
function acceleratorFrom(e: React.KeyboardEvent): string | null {
  const code = e.code;
  let key: string | null = null;
  if (/^Key[A-Z]$/.test(code)) key = code.slice(3);
  else if (/^Digit\d$/.test(code)) key = code.slice(5);
  else if (/^F\d{1,2}$/.test(code)) key = code;
  else if (code === "Space") key = "Space";
  else if (["Period", "Comma", "Slash", "Semicolon", "Quote", "BracketLeft", "BracketRight", "Backslash", "Minus", "Equal", "Backquote"].includes(code)) {
    key = { Period: ".", Comma: ",", Slash: "/", Semicolon: ";", Quote: "'", BracketLeft: "[", BracketRight: "]", Backslash: "\\", Minus: "-", Equal: "=", Backquote: "`" }[code]!;
  }
  if (!key) return null;
  const mods: string[] = [];
  if (mac() ? e.metaKey : e.ctrlKey) mods.push("CommandOrControl");
  if (mac() && e.ctrlKey) mods.push("Control");
  if (!mac() && e.metaKey) mods.push("Super");
  if (e.altKey) mods.push("Alt");
  if (e.shiftKey) mods.push("Shift");
  return [...mods, key].join("+");
}

function ShortcutRecorder({ value, onChange }: { value: string; onChange: (accel: string) => Promise<void> }) {
  const [recording, setRecording] = useState(false);
  return (
    <button
      type="button"
      onClick={() => setRecording(true)}
      onBlur={() => setRecording(false)}
      onKeyDown={(e) => {
        if (!recording) return;
        e.preventDefault();
        e.stopPropagation();
        if (e.key === "Escape") return setRecording(false);
        const accel = acceleratorFrom(e);
        if (!accel) return;
        setRecording(false);
        void onChange(accel);
      }}
      className="flex h-8 min-w-36 items-center justify-center gap-1 rounded-md bg-input px-2 text-[13px] ring-1 ring-line-strong/70 focus:outline-none focus:ring-2 focus:ring-accent"
      aria-label={t("Quick Access shortcut")}
    >
      {recording ? <span className="text-fg2">{t("Press a shortcut…")}</span> : shortcutKeys(value).map((k, i) => <Kbd key={i}>{k}</Kbd>)}
    </button>
  );
}

/** Settings → Security → "Desktop app". Only in the OpenPassword desktop app; renders nothing in a browser. */
export function DesktopSettingsSection() {
  const me = useVault((s) => s.me);
  const offline = useVault((s) => s.offline);
  const [settings, setSettings] = useState<DesktopSettings | null>(null);
  const [bio, setBio] = useState<BiometricStatus | null>(null);
  const [access, setAccess] = useState<AccessibilityStatus | null>(null);
  const [autofill, setAutofill] = useState<AutofillStatus | null>(null);
  const [busy, setBusy] = useState(false);
  const b = desktopBridge();

  useEffect(() => {
    if (!b || !me) return;
    let alive = true;
    void Promise.all([b.settings.get(), b.biometrics.status(me.id), b.accessibility.status(), b.autofill?.status(me.id) ?? null]).then(([s, bs, a, af]) => {
      if (!alive) return;
      setSettings(s);
      setBio(bs);
      setAccess(a);
      setAutofill(af);
    });
    const onFocus = () => {
      void b.accessibility.status().then((a) => alive && setAccess(a));
      void b.autofill?.status(me.id).then((af) => alive && setAutofill(af));
    };
    window.addEventListener("focus", onFocus);
    return () => {
      alive = false;
      window.removeEventListener("focus", onFocus);
    };
  }, [b, me]);

  if (!b || !me || !settings) return null;

  const update = async (patch: Parameters<typeof b.settings.set>[0]) => {
    try {
      setSettings(await b.settings.set(patch));
    } catch (e) {
      toastError(e);
    }
  };

  const setTouchId = async (on: boolean) => {
    setBusy(true);
    try {
      if (on) {
        const keys = useVault.getState().keys;
        if (!keys) throw new Error(t("Unlock OpenPassword first."));
        const raw = await rawSymKey(keys);
        try {
          await b.biometrics.enable(me.id, toB64(raw));
        } finally {
          raw.fill(0);
        }
        toast(t("{biometricName} unlock is on", { biometricName: biometricName(bio?.kind) }));
      } else {
        await b.biometrics.disable(me.id);
        toast(t("{biometricName} unlock is off", { biometricName: biometricName(bio?.kind) }));
      }
      setBio(await b.biometrics.status(me.id));
    } catch (e) {
      toastError(e instanceof Error ? new Error(e.message.replace(/^Error invoking remote method '[^']+': (Error: )?/, "")) : e);
    } finally {
      setBusy(false);
    }
  };

  const setAutofillOn = async (on: boolean) => {
    setBusy(true);
    try {
      if (on) await enableAutofill();
      else await disableAutofill();
      toast(on ? t("AutoFill in other apps is on") : t("AutoFill in other apps is off"));
      setAutofill((await b.autofill?.status(me.id)) ?? null);
    } catch (e) {
      toastError(e);
    } finally {
      setBusy(false);
    }
  };

  const trayWord = mac() ? t("menu bar") : t("system tray");
  return (
    <div className="mt-6" data-testid="desktop-settings">
      <h3 className="mb-1 flex items-center gap-2 text-[15px] font-semibold">
        <MonitorSmartphone size={16} className="text-fg2" /> {" "}{t("Desktop app")}
      </h3>
      <div className="divide-y divide-line">
        {me.authMethod !== "sso" &&
          (bio?.available ? (
            <Row
              title={t("Unlock with {biometricName}", { biometricName: biometricName(bio.kind) })}
              description={
                bio.kind === "hello" ? t("Unlock OpenPassword on this PC with your face, fingerprint or PIN. Your account key is kept encrypted with a key that only Windows Hello can produce. You'll need your password again when your session on the server ends, and after you change your password.") : t("Unlock OpenPassword on this Mac with your fingerprint. Your account key is kept encrypted by macOS and only released after Touch ID. You'll need your password again when your session on the server ends, and after you change your password.")
              }
            >
              <Toggle checked={!!bio.enabled} disabled={busy} onChange={(v) => void setTouchId(v)} label={t("Unlock with {biometricName}", { biometricName: biometricName(bio.kind) })} />
            </Row>
          ) : (
            <Row title={navigator.userAgent.includes("Windows") ? t("Unlock with Windows Hello") : t("Unlock with Touch ID")} description={bio?.reason ?? t("Not available on this computer.")}>
              <Fingerprint size={18} className="text-fg3" />
            </Row>
          ))}
        <Row
          title={t("Quick Access")}
          description={
            settings.shortcutRegistered ? t("Search your vaults from any app, copy values, or fill a sign-in form in the app you're using.") : t("This shortcut is used by another app. Choose a different one.")
          }
        >
          <div className="flex items-center gap-2">
            <ShortcutRecorder value={settings.quickAccessShortcut} onChange={(accel) => update({ quickAccessShortcut: accel })} />
            <Button size="sm" icon={<Keyboard size={13} />} onClick={() => b.openQuickAccess()}>
              {t("Open")}
            </Button>
          </div>
        </Row>
        <Row title={t("Press Return after filling")} description={t("Quick Access → Fill types your username, Tab and password; this also presses Return to sign in.")}>
          <Toggle checked={settings.fillPressEnter} onChange={(v) => void update({ fillPressEnter: v })} label={t("Press Return after filling")} />
        </Row>
        <Row
          title={t("Fill into other apps")}
          description={access?.ready === false ? access.message : access?.ready ? t("Allowed. Quick Access can type into the app you were using.") : t("Checking…")}
        >
          {access?.canOpenSettings && access.ready === false ? (
            <Button size="sm" onClick={() => void b.accessibility.openSettings()}>
              {t("Open Settings")}
            </Button>
          ) : (
            <span className={access?.ready ? "text-[12px] text-success" : "text-[12px] text-fg3"}>{access?.ready ? t("Allowed") : ""}</span>
          )}
        </Row>
        {autofill?.supported && me.authMethod !== "sso" && (
          <Row
            title={t("AutoFill in other apps")}
            description={
              !autofill.extensionPresent ? t("Fill passwords, one-time codes and passkeys in Safari, other browsers and apps. This build doesn't include the AutoFill extension.") : autofill.hasIndex && autofill.enabledInSystem !== true ? t("Now turn on OpenPassword in System Settings → General → AutoFill & Passwords.") : t("Fill passwords, one-time codes and passkeys in Safari, other browsers and apps, and save new passkeys to your Personal vault. Unlocks with Touch ID or your account password.")
            }
          >
            <div className="flex items-center gap-2">
              {autofill.hasIndex && autofill.enabledInSystem !== true && (
                <Button size="sm" onClick={() => void b.autofill?.openSettings()}>
                  {t("Open Settings")}
                </Button>
              )}
              <Toggle checked={autofill.hasIndex} disabled={busy || offline} onChange={(v) => void setAutofillOn(v)} label={t("AutoFill in other apps")} />
            </div>
          </Row>
        )}
        {b.codeLinks && b.autofill && (
          <Row title={t("Set up one-time passwords here")} description={t("Links that set up one-time passwords, and QR codes you click in Safari, can open OpenPassword. In System Settings → General → AutoFill & Passwords, choose it under “Set Up Codes In”.")}>
            <Button size="sm" onClick={() => void b.autofill?.openSettings()}>
              {t("Open Settings")}
            </Button>
          </Row>
        )}
        <Row title={t("Open at login")} description={settings.launchAtLoginSupported ? t("Start OpenPassword when you log in to this computer.") : t("Available in the installed app.")}>
          <Toggle checked={settings.launchAtLogin} disabled={!settings.launchAtLoginSupported} onChange={(v) => void update({ launchAtLogin: v })} label={t("Open at login")} />
        </Row>
        <Row title={t("Start in the {trayWord}", { trayWord })} description={t("Start without opening this window. OpenPassword stays in the {trayWord}, ready for Quick Access.", { trayWord })}>
          <Toggle checked={settings.startInTray} onChange={(v) => void update({ startInTray: v })} label={t("Start in the {trayWord}", { trayWord })} />
        </Row>
        <Row title={t("Server")} description={t("{server} — change it with {menu} → Change Server….", { server: (settings.serverUrl ?? "") + (offline ? ` ${t("(offline)")}` : ""), menu: mac() ? "OpenPassword" : t("File") })}>
          <span />
        </Row>
        {b.openDesktopSettings && (
          <Row title={t("More desktop settings")} description={b.textSnippets ? t("SSH agent and Git signing, text snippets, updates, start-up and Quick Access.") : t("SSH agent and Git signing, updates, start-up and Quick Access.")}>
            <Button size="sm" onClick={() => b.openDesktopSettings!()}>
              {t("Open Desktop Settings…")}
            </Button>
          </Row>
        )}
      </div>
    </div>
  );
}
