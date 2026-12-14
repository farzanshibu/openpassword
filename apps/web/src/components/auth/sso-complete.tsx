"use client";
import { use, useEffect, useRef, useState } from "react";
import { browser } from "react-dom";
import { useRouter, useSearchParams } from "next/navigation";
import { Laptop, ShieldAlert, ShieldCheck } from "lucide-react";
import { formatLinkCode, normalizeLinkCode, tn } from "@openpassword/core";
import { Button, Input, Spinner } from "@/components/ui";
import { FriendlyError, completeSsoSignin, completeSsoSignup, pollDeviceLink, signOut, submitLinkCode, type DeviceLinkView } from "@/lib/vault";
import { deviceName } from "@/lib/client";
import { AuthShell } from "./auth-shell";
import { AppHosts } from "./auth-gate";
import { t } from "@openpassword/core";
import { rich } from "@/lib/i18n-rich";

/** Where the identity provider sends people back: finish SSO sign-up, unlock, or get this device approved. */
export function SsoComplete() {
  use(browser("Single sign-on finishes in the browser, where the device key lives."));
  const router = useRouter();
  const mode = useSearchParams().get("mode");
  const [state, setState] = useState<"working" | "approval" | "error" | "extension">(mode === "extension" ? "extension" : "working");
  const [error, setError] = useState("");

  useEffect(() => {
    // the browser extension finishes its own sign-in (this tab has no session)
    if (mode === "extension") return;
    let alive = true;
    const go = async () => {
      try {
        if (mode === "signup") {
          await completeSsoSignup();
          if (alive) router.replace("/app");
          return;
        }
        const r = await completeSsoSignin();
        if (!alive) return;
        if (r.kind === "unlocked") router.replace("/app");
        else setState("approval");
      } catch (e) {
        if (!alive) return;
        setError(e instanceof FriendlyError ? e.message : t("Single sign-on couldn't be completed."));
        setState("error");
      }
    };
    go();
    return () => {
      alive = false;
    };
  }, [mode, router]);

  return (
    <AuthShell>
      {state === "working" && (
        <div className="flex flex-col items-center py-8 text-center">
          <Spinner size={26} />
          <h1 className="mt-4 text-[18px] font-semibold">{mode === "signup" ? t("Setting up your account…") : t("Unlocking…")}</h1>
          <p className="mt-1 text-[13px] text-fg2">{mode === "signup" ? t("Creating your encryption keys on this device.") : t("Opening your vaults with this device's key.")}</p>
        </div>
      )}
      {state === "extension" && (
        <div className="py-8 text-center">
          <ShieldCheck size={26} className="mx-auto text-fg3" />
          <h1 className="mt-3 text-[18px] font-semibold">{t("Signed in")}</h1>
          <p className="mt-2 text-[13.5px] text-fg2">{t("Continue in the OpenPassword extension. You can close this tab.")}</p>
        </div>
      )}
      {state === "approval" && <DeviceLinkWait onUnlocked={() => router.replace("/app")} />}
      {state === "error" && (
        <div className="text-center">
          <ShieldCheck size={26} className="mx-auto text-fg3" />
          <h1 className="mt-3 text-[18px] font-semibold">{t("Single sign-on didn't finish")}</h1>
          <p className="mt-2 text-[13.5px] text-fg2">{error}</p>
          <Button variant="primary" className="mt-5" onClick={() => router.replace("/signin")}>
            {t("Back to sign in")}
          </Button>
        </div>
      )}
      <AppHosts />
    </AuthShell>
  );
}

/**
 * The new device waits for another of the person's devices (or an administrator) to approve it. The approver shows a
 * 6-character code; typing it here proves to both sides that nobody in between (not even the server) swapped keys.
 */
function DeviceLinkWait({ onUnlocked }: { onUnlocked: () => void }) {
  const router = useRouter();
  const [view, setView] = useState<DeviceLinkView>({ kind: "waiting", failures: 0 });
  const [code, setCode] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const lastRound = useRef(0);
  const lastFailures = useRef(0);

  useEffect(() => {
    let alive = true;
    let timer: ReturnType<typeof setTimeout>;
    const tick = async () => {
      try {
        const v = await pollDeviceLink();
        if (!alive) return;
        if (v.kind === "unlocked") return onUnlocked();
        const failures = v.kind === "code" || v.kind === "waiting" ? v.failures : lastFailures.current;
        if (failures > lastFailures.current) setError(t("That code didn't match. Enter the new code shown on your other device."));
        lastFailures.current = failures;
        if (v.kind === "code" && v.round !== lastRound.current) {
          // a new round (first, or after a wrong code): new code, fresh input
          lastRound.current = v.round;
          setCode("");
        }
        setView(v);
        if (v.kind === "cancelled") return;
      } catch {
        /* keep waiting (network hiccup) */
      }
      if (alive) timer = setTimeout(tick, 2000);
    };
    void tick();
    return () => {
      alive = false;
      clearTimeout(timer);
    };
  }, [onUnlocked]);

  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      await submitLinkCode(code);
      setView({ kind: "verifying" });
    } catch (err) {
      setError(err instanceof FriendlyError ? err.message : t("That didn't work. Try again."));
    } finally {
      setBusy(false);
    }
  };
  const cancel = () => signOut().then(() => router.replace("/signin"));

  if (view.kind === "cancelled") {
    return (
      <div className="text-center">
        <span className="mx-auto flex size-12 items-center justify-center rounded-2xl bg-danger/10 text-danger">
          <ShieldAlert size={24} />
        </span>
        <h1 className="mt-4 text-[20px] font-semibold">{t("This device wasn't approved")}</h1>
        <p className="mt-2 text-[13.5px] leading-relaxed text-fg2">{view.message}</p>
        <Button variant="primary" className="mt-6" onClick={cancel}>
          {t("Sign In Again")}
        </Button>
      </div>
    );
  }

  return (
    <div className="text-center">
      <span className="mx-auto flex size-12 items-center justify-center rounded-2xl bg-accent/15 text-link">
        <Laptop size={24} />
      </span>
      <h1 className="mt-4 text-[20px] font-semibold">{t("Approve this device")}</h1>
      {view.kind === "code" ? (
        <form onSubmit={submit} className="mt-2">
          <p className="text-[13.5px] leading-relaxed text-fg2">
            {view.approver?.kind === "admin" ? (
              <>
                {rich(t("<b>{name}</b> is approving this device. Enter the code they read to you."), { b: (c) => <b className="text-fg">{c}</b> }, { name: view.approver.name || t("An administrator") })}
              </>
            ) : (
              <>{t("Enter the code shown on your other device.")}</>
            )}
          </p>
          <Input
            autoFocus
            aria-label={t("Approval code")}
            autoComplete="one-time-code"
            spellCheck={false}
            placeholder={t("ABC-DEF")}
            className="mx-auto mt-5 h-12 max-w-[220px] text-center font-mono text-[22px] uppercase tracking-[0.25em]"
            value={code.length > 3 ? formatLinkCode(code) : code}
            onChange={(e) => setCode(normalizeLinkCode(e.target.value).slice(0, 6))}
          />
          {error && <p className="mt-2 text-[13px] text-danger" role="alert">{error}</p>}
          <Button type="submit" variant="primary" size="lg" loading={busy} disabled={code.length !== 6} className="mt-4 w-full">
            {t("Approve This Device")}
          </Button>
          {view.failures > 0 && <p className="mt-3 text-[12px] text-fg3">{tn("{count} more try before the request is cancelled.", "{count} more tries before the request is cancelled.", view.maxFailures - view.failures)}</p>}
        </form>
      ) : (
        <>
          <p className="mt-2 text-[13.5px] leading-relaxed text-fg2">
            {rich(t("To keep your data end-to-end encrypted, a device you're already signed in on needs to approve <b>{deviceName}</b>. Open OpenPassword there and choose<b2> Approve</b2> — it shows a code to enter here. Or ask an administrator to approve it and read you the code."), { b: (c) => <b className="text-fg">{c}</b>, b2: (c) => <b className="text-fg">{c}</b> }, { deviceName: deviceName() })}
          </p>
          {error && <p className="mt-3 text-[13px] text-danger" role="alert">{error}</p>}
          <div className="mt-5 flex items-center justify-center gap-2 text-[13px] text-fg2" role="status">
            <Spinner size={14} /> {view.kind === "verifying" ? t("Checking the code…") : view.kind === "waiting" && view.failures > 0 ? t("Waiting for a new code…") : t("Waiting for approval…")}
          </div>
        </>
      )}
      <Button variant="ghost" className="mt-5" onClick={cancel}>
        {t("Cancel")}
      </Button>
    </div>
  );
}
