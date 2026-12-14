/** Single sign-on screens: waiting for this browser to be approved, and approving another device (background/sso.ts). */
import { formatLinkCode, normalizeLinkCode } from "@openpassword/core";
import { useCallback, useEffect, useRef, useState, type FormEvent } from "react";
import { send, type PendingSignIn, type SsoLinkView } from "../shared/messages.ts";
import { Logo, Spinner, toast, whenText } from "./ui.tsx";
import { t, tn } from "@openpassword/core/i18n/index";

const message = (e: unknown) => (e instanceof Error ? e.message : t("Something went wrong. Try again."));

/** This browser signed in with single sign-on and needs one of the person's devices (or an admin) to approve it. */
export function DeviceLink({ onDone }: { onDone: () => void }) {
  const [view, setView] = useState<SsoLinkView>({ kind: "waiting", failures: 0 });
  const [code, setCode] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const round = useRef(0);
  const failed = useRef(0);
  const done = useRef(onDone);
  done.current = onDone;

  useEffect(() => {
    let alive = true;
    let timer: ReturnType<typeof setTimeout>;
    const tick = async () => {
      try {
        const v = await send("ssoLinkPoll");
        if (!alive) return;
        if (v.kind === "unlocked" || v.kind === "cancelled") return done.current();
        const failures = v.kind === "verifying" ? failed.current : v.failures;
        if (failures > failed.current) setError(t("That code didn't match. Enter the new code shown on your other device."));
        failed.current = failures;
        if (v.kind === "code" && v.round !== round.current) {
          round.current = v.round;
          setCode("");
        }
        setView(v);
      } catch {
        /* keep waiting (network hiccup) */
      }
      if (alive) timer = setTimeout(tick, 1500);
    };
    void tick();
    return () => {
      alive = false;
      clearTimeout(timer);
    };
  }, []);

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      await send("ssoLinkSubmit", { code });
      setView({ kind: "verifying" });
    } catch (err) {
      setError(message(err));
    } finally {
      setBusy(false);
    }
  };
  const cancel = async () => {
    await send("ssoCancel");
    onDone();
  };

  return (
    <div className="auth" id="device-link">
      <div className="brand">
        <Logo size={48} />
        <div className="name">{t("Approve this browser")}</div>
        {view.kind === "code" ? (
          <div className="who">
            {view.approver?.kind === "admin" ? t("{name} is approving this browser. Enter the code they read to you.", { name: view.approver.name || t("An administrator") }) : t("Enter the code shown on your other device.")}
          </div>
        ) : (
          <div className="who">{t("Open OpenPassword on a device you're already signed in on and choose Approve. It shows a code to enter here. Or ask an administrator to approve it and read you the code.")}</div>
        )}
      </div>
      {view.kind === "code" ? (
        <form onSubmit={submit} autoComplete="off">
          <input
            id="link-code"
            className="input code mono"
            aria-label={t("Approval code")}
            autoComplete="one-time-code"
            spellCheck={false}
            placeholder="ABC-DEF"
            autoFocus
            value={code.length > 3 ? formatLinkCode(code) : code}
            onChange={(e) => setCode(normalizeLinkCode(e.target.value).slice(0, 6))}
          />
          {error && <div className="error">{error}</div>}
          <button id="link-submit" className="btn primary block" style={{ marginTop: 14 }} disabled={busy || code.length !== 6}>
            {busy ? <Spinner /> : null}
            {t("Approve this browser")}
          </button>
          {view.failures > 0 && <p className="note" style={{ textAlign: "center" }}>{tn("1 more try before the request is cancelled.", "{count} more tries before the request is cancelled.", view.maxFailures - view.failures)}</p>}
        </form>
      ) : (
        <>
          {error && <div className="error">{error}</div>}
          <p className="note" role="status" style={{ textAlign: "center" }}>
            <Spinner size={13} /> {view.kind === "verifying" ? t("Checking the code…") : view.kind === "waiting" && view.failures > 0 ? t("Waiting for a new code…") : t("Waiting for approval…")}
          </p>
        </>
      )}
      <div style={{ textAlign: "center", marginTop: 14 }}>
        <button type="button" className="linkbtn" id="link-cancel" onClick={cancel}>
          {t("Cancel")}
        </button>
      </div>
    </div>
  );
}

type Step = { kind: "starting" } | { kind: "code"; code: string; mismatch: boolean; failures: number } | { kind: "over"; message: string; retry: boolean };

/** Shows a one-time code for a new device; the account key is only sent once that device proves it has the code. */
export function ApproveDevice({ device, onClose }: { device: PendingSignIn; onClose: () => void }) {
  const [step, setStep] = useState<Step>({ kind: "starting" });
  const alive = useRef(true);
  const failures = useRef(0);

  const start = useCallback(
    async (mismatch = false) => {
      setStep({ kind: "starting" });
      try {
        const r = await send("approveStart", { deviceId: device.id });
        if (alive.current) setStep({ kind: "code", code: r.code, mismatch, failures: failures.current });
        else void send("approveStop");
      } catch (e) {
        if (alive.current) setStep({ kind: "over", message: message(e), retry: true });
      }
    },
    [device.id],
  );

  useEffect(() => {
    alive.current = true;
    void start();
    return () => {
      alive.current = false;
    };
  }, [start]);

  const code = step.kind === "code" ? step.code : null;
  useEffect(() => {
    if (!code) return;
    let stop = false;
    let timer: ReturnType<typeof setTimeout>;
    const tick = async () => {
      try {
        const r = await send("approveCheck");
        if (stop) return;
        failures.current = r.failures;
        if (r.result === "approved") {
          toast(t("Device approved"));
          return onClose();
        }
        if (r.result === "mismatch") return void start(true);
        if (r.result === "cancelled") return setStep({ kind: "over", message: t("The request was cancelled: the code was entered wrong too many times, or it was withdrawn."), retry: false });
        if (r.result === "expired") return setStep({ kind: "over", message: t("That code expired."), retry: true });
      } catch {
        /* keep waiting */
      }
      if (!stop) timer = setTimeout(tick, 1500);
    };
    timer = setTimeout(tick, 1000);
    return () => {
      stop = true;
      clearTimeout(timer);
    };
  }, [code, onClose, start]);

  const close = () => {
    alive.current = false;
    void send("approveStop");
    onClose();
  };
  const deny = async () => {
    alive.current = false;
    try {
      await send("denyDevice", { deviceId: device.id });
      toast(t("Request denied"));
    } catch (e) {
      toast(message(e));
    }
    onClose();
  };

  return (
    <div className="auth" id="approve-device">
      <div className="brand">
        <Logo size={44} />
        <div className="name">{t("Approve new device")}</div>
        <div className="who">
          {device.name}
          {device.ip ? ` · IP ${device.ip}` : ""} · {whenText(device.createdAt)}
        </div>
      </div>
      {step.kind === "starting" && (
        <p className="note" style={{ textAlign: "center" }}>
          <Spinner /> {t("Preparing a code…")}
        </p>
      )}
      {step.kind === "code" && (
        <>
          {step.mismatch && <div className="error">{t("The code entered on the device didn't match, so nothing was sent. Here's a new code.")}</div>}
          <p className="note">{t("Enter this code on the new device. Only continue if you just signed in there yourself, and never read it to anyone.")}</p>
          <div className="mono" data-testid="link-code" style={{ fontSize: 32, fontWeight: 600, letterSpacing: "0.2em", textAlign: "center", margin: "14px 0" }}>
            {formatLinkCode(step.code)}
          </div>
          <p className="note" role="status" style={{ textAlign: "center" }}>
            <Spinner size={13} /> {t("Waiting for the code on the new device…")}
          </p>
        </>
      )}
      {step.kind === "over" && (
        <>
          <div className="error">{step.message}</div>
          {step.retry && (
            <button className="btn primary block" style={{ marginTop: 12 }} onClick={() => void start()}>
              {t("Show a new code")}
            </button>
          )}
        </>
      )}
      <div style={{ display: "flex", justifyContent: "space-between", marginTop: 14 }}>
        <button type="button" className="linkbtn" onClick={deny}>
          {t("Deny")}
        </button>
        <button type="button" className="linkbtn" onClick={close}>
          {t("Close")}
        </button>
      </div>
    </div>
  );
}

/** A banner per new sign-in waiting for approval (single sign-on accounts, while unlocked). */
export function usePendingDevices(enabled: boolean) {
  const [devices, setDevices] = useState<PendingSignIn[]>([]);
  const load = useCallback(() => void send("pendingDevices").then((r) => setDevices(r.devices), () => {}), []);
  useEffect(() => {
    if (!enabled) return setDevices([]);
    load();
    const timer = setInterval(load, 5000);
    return () => clearInterval(timer);
  }, [enabled, load]);
  return { devices, load };
}
