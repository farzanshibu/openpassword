"use client";
import { useCallback, useEffect, useRef, useState } from "react";
import { Laptop, ShieldAlert, ShieldCheck } from "lucide-react";
import { formatLinkCode, type DeviceInfo, tn } from "@openpassword/core";
import { Button, Spinner } from "@/components/ui";
import { Modal } from "@/components/ui/modal";
import { toast, toastError } from "@/components/ui/toast";
import { DeviceApproval, FriendlyError, denyDevice } from "@/lib/vault";
import { t } from "@openpassword/core";
import { rich } from "@/lib/i18n-rich";
import { uiLocale } from "@/lib/locale";

type Phase = { kind: "starting" } | { kind: "code"; code: string; mismatch: boolean; failures: number; maxFailures: number } | { kind: "expired" } | { kind: "cancelled" } | { kind: "error"; message: string };

/**
 * Approving a new device: shows a one-time code to enter on that device, then releases the account key to it only if
 * it proves it got the same code (code-checked link, packages/core/src/device-link.ts). Used for a person's own devices
 * and, with `admin`, by an administrator approving someone's device with the recovery key.
 */
export function DeviceApprovalDialog({
  device,
  approval,
  onClose,
  admin,
}: {
  device: DeviceInfo;
  approval: () => DeviceApproval;
  onClose: (approved: boolean) => void;
  /** an administrator approving for `admin.name` */
  admin?: { name: string };
}) {
  const [phase, setPhase] = useState<Phase>({ kind: "starting" });
  const ref = useRef<DeviceApproval | null>(null);
  const open = useRef(true);
  // the parent passes new closures on every render; the approval in progress must not restart because of that
  const factory = useRef(approval);
  const closeRef = useRef(onClose);
  useEffect(() => {
    closeRef.current = onClose;
  });

  const start = useCallback(async (mismatch: boolean) => {
    ref.current ??= factory.current();
    try {
      const r = await ref.current.start();
      if (open.current) setPhase({ kind: "code", code: r.code, mismatch, failures: r.failures, maxFailures: 3 });
    } catch (e) {
      if (open.current) setPhase({ kind: "error", message: e instanceof FriendlyError ? e.message : t("Couldn't start the approval.") });
    }
  }, []);

  useEffect(() => {
    open.current = true;
    void start(false);
    return () => {
      open.current = false;
    };
  }, [start]);

  // poll for the new device's answer while a code is shown
  const code = phase.kind === "code" ? phase.code : null;
  useEffect(() => {
    if (!code) return;
    let alive = true;
    let timer: ReturnType<typeof setTimeout>;
    const tick = async () => {
      try {
        const r = await ref.current!.check();
        if (!alive) return;
        if (r.result === "approved") {
          toast(admin ? t("Approved {name}. It's finishing setup now.", { name: device.name }) : t("Device approved"));
          return closeRef.current(true);
        }
        if (r.result === "mismatch") {
          setPhase({ kind: "starting" });
          return void start(true);
        }
        if (r.result === "cancelled") return setPhase({ kind: "cancelled" });
        if (r.result === "expired") return setPhase({ kind: "expired" });
      } catch (e) {
        if (alive) setPhase({ kind: "error", message: e instanceof FriendlyError ? e.message : t("The approval failed.") });
        return;
      }
      if (alive) timer = setTimeout(tick, 1500);
    };
    timer = setTimeout(tick, 1500);
    return () => {
      alive = false;
      clearTimeout(timer);
    };
  }, [code, admin, device.name, start]);

  const deny = async () => {
    try {
      await denyDevice(device);
      toast(t("Request denied"));
      onClose(false);
    } catch (e) {
      toastError(e);
    }
  };

  const close = () => {
    void ref.current?.abandon();
    onClose(false);
  };

  return (
    <Modal open onClose={close} title={admin ? t("Approve {name}'s device", { name: admin.name }) : t("Approve new device")} width={440}>
      <div className="p-6 text-center">
        <div className="mx-auto flex max-w-[320px] items-center gap-3 rounded-xl bg-card px-3 py-2.5 text-left ring-1 ring-line">
          <Laptop size={18} className="shrink-0 text-fg2" />
          <div className="min-w-0">
            <div className="truncate text-[13.5px] font-medium">{device.name}</div>
            <div className="text-[12px] text-fg2">
              {t("Asked {date}", { date: new Date(device.createdAt).toLocaleString(uiLocale(), { dateStyle: "medium", timeStyle: "short" }) })}{device.ip ? ` · ${device.ip}` : ""}
            </div>
          </div>
        </div>
        {phase.kind === "starting" && (
          <div className="flex justify-center py-10">
            <Spinner size={22} label={t("Preparing a code")} />
          </div>
        )}
        {phase.kind === "code" && (
          <>
            {phase.mismatch && (
              <p className="mt-4 rounded-md bg-warn/10 px-3 py-2 text-[12.5px]" role="alert">
                {t("The code entered on the device didn't match, so nothing was sent. Here's a new code.")}
              </p>
            )}
            <p className="mt-5 text-[13.5px] leading-relaxed text-fg2">
              {admin ? (
                <>
                  {rich(t("Read this code to <b>{name}</b> — on a call or in person, not by email or chat — and have them enter it on the new device."), { b: (c) => <b className="text-fg">{c}</b> }, { name: admin.name })}
                </>
              ) : (
                <>{t("Enter this code on the new device. Only continue if you just signed in there yourself — never read it to anyone.")}</>
              )}
            </p>
            <div className="mt-4 font-mono text-[34px] font-semibold tracking-[0.2em]" aria-label={t("Code {code}", { code: phase.code.split("").join(" ") })} data-testid="link-code">
              {formatLinkCode(phase.code)}
            </div>
            <div className="mt-3 flex items-center justify-center gap-2 text-[12.5px] text-fg2" role="status">
              <Spinner size={13} /> {" "}{t("Waiting for the code on the new device…")}
            </div>
            {phase.failures > 0 && <p className="mt-2 text-[12px] text-fg3">{tn("{count} more try before the request is cancelled.", "{count} more tries before the request is cancelled.", 3 - phase.failures)}</p>}
          </>
        )}
        {phase.kind === "expired" && (
          <>
            <p className="mt-5 text-[13.5px] text-fg2">{t("That code expired.")}</p>
            <Button className="mt-3" variant="primary" onClick={() => (setPhase({ kind: "starting" }), void start(false))}>
              {t("Show a New Code")}
            </Button>
          </>
        )}
        {phase.kind === "cancelled" && (
          <div className="mt-5">
            <ShieldAlert size={22} className="mx-auto text-danger" />
            <p className="mt-2 text-[13.5px] leading-relaxed text-fg2">{t("The code was entered wrong too many times, so the request was cancelled and that device was signed out.")}</p>
          </div>
        )}
        {phase.kind === "error" && (
          <div className="mt-5">
            <ShieldAlert size={22} className="mx-auto text-danger" />
            <p className="mt-2 text-[13.5px] text-fg2">{phase.message}</p>
          </div>
        )}
        <div className="mt-6 flex items-center justify-center gap-2 text-[12px] text-fg3">
          <ShieldCheck size={13} /> {" "}{t("The code proves nobody in between — not even the server — can swap in their own key.")}
        </div>
      </div>
      <div className="flex justify-end gap-2 border-t border-line bg-menu px-4 py-3">
        {!admin && phase.kind !== "cancelled" && (
          <Button variant="ghost" className="mr-auto text-danger" onClick={deny}>
            {t("Deny Request")}
          </Button>
        )}
        <Button onClick={close}>{phase.kind === "cancelled" || phase.kind === "error" ? t("Close") : t("Cancel")}</Button>
      </div>
    </Modal>
  );
}
