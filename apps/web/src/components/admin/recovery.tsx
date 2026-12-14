"use client";
import { useState } from "react";
import { LifeBuoy, ShieldCheck, TriangleAlert } from "lucide-react";
import { Button } from "@/components/ui";
import { toast, toastError } from "@/components/ui/toast";
import { api } from "@/lib/client";
import { sync, useVault } from "@/lib/vault";
import { keyContext, useLoad, useMe } from "./data";
import { missingRecoveryHolders, setUpRecovery, shareRecoveryKey } from "./keys";
import { Badge, Callout, Panel, Pending } from "./kit";
import { t, tn, msg } from "@openpassword/core";
import { rich } from "@/lib/i18n-rich";

const loadRecovery = async () => {
  const [keys, members] = await Promise.all([api.recoveryKeys(), api.adminMembers()]);
  return { keys, members };
};

export const RECOVERY_EXPLAINER =
  msg("Account recovery lets owners and administrators give someone back access to their vaults if they forget their account password or lose their Secret Key, without the server ever being able to decrypt anything.");

const names = (list: { name: string }[]) => (list.length <= 3 ? list.map((m) => m.name).join(", ") : `${list.slice(0, 2).map((m) => m.name).join(", ")} and ${list.length - 2} more`);

/**
 * Family and team accounts: turn on account recovery (owners) and make sure every owner and administrator
 * holds the recovery key. `compact` renders only a callout, and only when something needs attention.
 */
export function RecoverySetup({ compact }: { compact?: boolean }) {
  const account = useVault((s) => s.account);
  const me = useMe();
  const { data, error, reload, mutate } = useLoad(loadRecovery);
  const [busy, setBusy] = useState(false);

  if (!account || account.type === "individual") return null;
  if (!data) return compact ? null : <Panel title={t("Account recovery")}><Pending error={error} onRetry={reload} what={t("account recovery")} /></Panel>;

  const { keys, members } = data;
  const on = !!keys.publicKey;
  const iHold = !!keys.myEncKey;
  const missing = missingRecoveryHolders(keys, members);
  const isOwner = me.role === "owner";

  const setUp = async () => {
    setBusy(true);
    try {
      const next = await setUpRecovery(keyContext(), members);
      useVault.setState({ recoveryPublicKey: next.publicKey });
      // Syncing adds recovery copies of the vault keys this browser holds; everyone else's apps do the same.
      void sync();
      mutate((d) => ({ ...d, keys: next }));
      toast(tn("Account recovery is on. {count} owner or administrator can now recover accounts.", "Account recovery is on. {count} owners and administrators can now recover accounts.", next.holderIds.length));
    } catch (e) {
      toastError(e);
    } finally {
      setBusy(false);
    }
  };

  const share = async () => {
    setBusy(true);
    try {
      const next = await shareRecoveryKey(keyContext(), missing, keys);
      mutate((d) => ({ ...d, keys: next }));
      toast(t("Shared the recovery key with {names}", { names: names(missing) }));
    } catch (e) {
      toastError(e);
    } finally {
      setBusy(false);
    }
  };

  const setUpButton = (
    <Button size="sm" variant="primary" icon={<LifeBuoy size={14} />} loading={busy} onClick={setUp}>
      {t("Set up account recovery")}
    </Button>
  );
  const shareButton = (
    <Button size="sm" variant="primary" loading={busy} onClick={share}>
      {t("Share recovery key")}
    </Button>
  );

  if (compact) {
    if (!on) {
      return (
        <Callout tone="accent" icon={LifeBuoy} action={isOwner ? setUpButton : undefined}>
          <b>{t("Account recovery isn't set up.")}</b> {t(RECOVERY_EXPLAINER)} {!isOwner && t("Ask an owner to turn it on from the Dashboard.")}
        </Callout>
      );
    }
    if (!missing.length || !iHold) return null;
    return (
      <Callout tone="warn" icon={TriangleAlert} action={shareButton}>
        {missing.length === 1 ? rich(t("<b>{names} can't recover accounts yet.</b> Share the recovery key with them so they can help people who are locked out."), { b: (c) => <b>{c}</b> }, { names: names(missing) }) : rich(t("<b>{names} can't recover accounts yet.</b> Share the recovery key with every owner and administrator so they can help people who are locked out."), { b: (c) => <b>{c}</b> }, { names: names(missing) })}
      </Callout>
    );
  }

  return (
    <Panel
      title={
        <h2 className="flex items-center gap-2 text-[14px] font-semibold">
          <LifeBuoy size={16} className="text-fg2" /> {" "}{t("Account recovery")}
        </h2>
      }
      actions={on ? <Badge tone="success">{t("On")}</Badge> : <Badge>{t("Off")}</Badge>}
    >
      <p className="text-[13px] leading-relaxed text-fg2">{t(RECOVERY_EXPLAINER)}</p>
      {!on ? (
        <div className="mt-4 flex flex-wrap items-center gap-3">
          {isOwner ? setUpButton : <span className="text-[12.5px] text-fg3">{t("Only owners can turn on account recovery.")}</span>}
          <span className="text-[12px] text-fg3">{t("A recovery key is created in your browser and shared with every owner and administrator.")}</span>
        </div>
      ) : (
        <div className="mt-4 space-y-3">
          <p className="flex items-center gap-2 text-[13px]">
            <ShieldCheck size={15} className="shrink-0 text-success" aria-hidden />
            <span>
              {iHold ? tn("{count} owner or administrator holds the recovery key, including you.", "{count} owners and administrators hold the recovery key, including you.", keys.holderIds.length) : tn("{count} owner or administrator holds the recovery key. You don't hold it yet.", "{count} owners and administrators hold the recovery key. You don't hold it yet.", keys.holderIds.length)}
            </span>
          </p>
          {missing.length > 0 && (
            <Callout tone="warn" icon={TriangleAlert} action={iHold ? shareButton : undefined}>
              {missing.length === 1 ? rich(t("<b>{names}</b> doesn't hold the recovery key yet."), { b: (c) => <b>{c}</b> }, { names: names(missing) }) : rich(t("<b>{names}</b> don't hold the recovery key yet."), { b: (c) => <b>{c}</b> }, { names: names(missing) })}
              {!iHold && <> {t("Someone who holds it can share it from here.")}</>}
            </Callout>
          )}
          <p className="text-[12px] leading-relaxed text-fg3">
            {t("Vaults become recoverable as people use OpenPassword: each app adds a recovery copy of the keys for the vaults it can open. Recover someone from People.")}
          </p>
        </div>
      )}
    </Panel>
  );
}
