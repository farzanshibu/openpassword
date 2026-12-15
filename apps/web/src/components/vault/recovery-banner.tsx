"use client";
import { useEffect } from "react";
import { AlertTriangle, LifeBuoy, ShieldAlert } from "lucide-react";
import { Button, InfoTip } from "@/components/ui";
import { toast, toastError } from "@/components/ui/toast";
import { cancelPendingReset } from "@/lib/recovery-api";
import { useVault } from "@/lib/vault";
import { ui, useUI } from "./ui-store";
import { refreshRecovery, useRecovery } from "./recovery-store";
import { t } from "@openpassword/core";
import { rich } from "@/lib/i18n-rich";
import { uiLocale } from "@/lib/locale";

const when = (t_: number) => new Date(t_).toLocaleString(uiLocale(), { dateStyle: "medium", timeStyle: "short" });

/**
 * Above the vault, for things that can't be missed: a pending "start over" (with Cancel), an emergency access request,
 * and, until there's one, a reminder to set up another way back in.
 */
export function RecoveryBanner() {
  const overview = useRecovery((s) => s.overview);
  const offline = useVault((s) => s.offline);
  const userId = useVault((s) => s.me?.id);
  const settingsOpen = useUI((s) => !!s.settings);

  // on sign-in, every minute, and after Settings closes (where methods are set up)
  useEffect(() => {
    useRecovery.setState({ overview: null });
  }, [userId]);
  useEffect(() => {
    if (offline || settingsOpen) return;
    void refreshRecovery();
    const t_ = setInterval(() => void refreshRecovery(), 60_000);
    return () => clearInterval(t_);
  }, [userId, offline, settingsOpen]);

  if (!overview || offline) return null;
  const open = () => ui.set({ settings: "recovery" });
  const bar = "no-print flex flex-wrap items-center gap-3 border-b border-line px-4 py-2.5 text-[13px]";
  const pending = overview.reset.pending;
  const request = overview.requests[0];
  return (
    <>
      {pending && (
        <div role="alert" className={`${bar} bg-danger/15`}>
          <ShieldAlert size={16} className="shrink-0 text-danger" />
          <span className="min-w-0 flex-1">
            {rich(t("<b>Someone asked to erase your data and start over.</b> It can happen after {when}. If that isn't you, cancel it and change your email password."), { b: (c) => <b>{c}</b> }, { when: when(pending.readyAt) })}
          </span>
          <Button
            size="sm"
            variant="primary"
            onClick={() =>
              cancelPendingReset()
                .then(() => {
                  toast(t("Cancelled. Nothing will be erased."));
                  return refreshRecovery();
                })
                .catch(toastError)
            }
          >
            {t("Cancel it")}
          </Button>
        </div>
      )}
      {request && (
        <div role="alert" className={`${bar} bg-danger/15`}>
          <AlertTriangle size={16} className="shrink-0 text-danger" />
          <span className="min-w-0 flex-1">
            {rich(t("<b>{name} asked for emergency access to your account.</b> Unless you reject the request, they get access from {when}."), { b: (c) => <b>{c}</b> }, { name: request.name ?? request.email, when: when(request.availableAt) })}
          </span>
          <Button size="sm" variant="primary" onClick={open}>
            {t("Review")}
          </Button>
        </div>
      )}
      {!overview.backedUp && (
        <div role="status" className={`${bar} bg-warn/15`} data-testid="recovery-reminder">
          <LifeBuoy size={16} className="shrink-0 text-warn" />
          <span className="flex min-w-0 flex-1 items-center gap-1.5">
            <b>{t("Set up account recovery")}</b>
            <InfoTip>{t("If you lose your password or Secret Key, nobody — not even the people running this server — can recover your data.")}</InfoTip>
          </span>
          <Button size="sm" onClick={open}>
            {t("Set up")}
          </Button>
        </div>
      )}
    </>
  );
}
