"use client";
import { useCallback, useEffect, useState } from "react";
import { HardDrive, Sparkles } from "lucide-react";
import type { StorageDetails } from "@openpassword/core";
import { Button, cx } from "@/components/ui";
import { Skeleton } from "@/components/ui/skeleton";
import { toast, toastError } from "@/components/ui/toast";
import { VaultIcon } from "@/components/icons/vault-icon";
import { api } from "@/lib/client";
import { useVault } from "@/lib/vault";
import { formatBytes, reconcileAttachments } from "@/lib/vault-model";
import { t, tn } from "@openpassword/core";
import { counts } from "@/lib/counts";

/**
 * Settings → Account: attachment storage of the account (all its people) against the server's limit, the part in
 * each vault I can open, and a clean-up of attachments nothing uses any more.
 */
export function StorageSection() {
  const vaults = useVault((s) => s.vaults);
  const offline = useVault((s) => s.offline);
  const [data, setData] = useState<StorageDetails | null>(null);
  const [error, setError] = useState(false);
  const [busy, setBusy] = useState(false);
  const load = useCallback(() => {
    api.storageDetails().then(
      (d) => (setData(d), setError(false)),
      () => setError(true),
    );
  }, []);
  useEffect(load, [load]);
  const pct = data?.limit ? Math.min(100, (data.used / data.limit) * 100) : 0;
  const tone = pct >= 95 ? "bg-danger" : pct >= 80 ? "bg-warn" : "bg-accent";
  const named = (data?.byVault ?? [])
    .map((b) => ({ ...b, vault: vaults.find((v) => v.id === b.vaultId) }))
    .filter((b) => b.vault)
    .sort((a, b) => b.used - a.used);
  return (
    <section className="py-3.5" aria-labelledby="storage-title">
      <div className="flex items-center justify-between gap-4">
        <div className="min-w-0">
          <div id="storage-title" className="flex items-center gap-1.5 text-[14px]">
            <HardDrive size={14} className="text-fg2" /> {" "}{t("Attachment storage")}
          </div>
          <div className="mt-0.5 text-[12.5px] text-fg2">{t("Shared by everyone in your account. Sizes are of the encrypted files.")}</div>
        </div>
        <Button
          size="sm"
          icon={<Sparkles size={13} />}
          loading={busy}
          disabled={offline}
          onClick={async () => {
            setBusy(true);
            try {
              const r = await reconcileAttachments(true);
              toast(r.deleted ? tn("Removed {count} unused attachment ({size})", "Removed {count} unused attachments ({size})", r.deleted, { size: formatBytes(r.freed) }) : t("No unused attachments found"));
              load();
            } catch (e) {
              toastError(e);
            } finally {
              setBusy(false);
            }
          }}
        >
          {t("Clean Up")}
        </Button>
      </div>
      {error && !data ? (
        <p className="mt-2 text-[12.5px] text-fg2">{t("Storage usage isn't available right now.")}</p>
      ) : !data ? (
        <Skeleton className="mt-3 h-2.5 w-full rounded-full" />
      ) : (
        <>
          <div className="mt-3 flex items-baseline justify-between text-[13px]">
            <span>
              <b className="font-semibold">{formatBytes(data.used)}</b> {data.limit !== null ? t("of {limit} used", { limit: formatBytes(data.limit) }) : t("used")}
            </span>
            <span className="text-[12px] text-fg2">
              {counts.attachment(data.count)}
              {data.limit === null ? ` · ${t("no limit")}` : ""}
            </span>
          </div>
          {data.limit !== null && (
            <div className="mt-1.5 h-2 w-full overflow-hidden rounded-full bg-input ring-1 ring-line" role="progressbar" aria-label={t("Attachment storage used")} aria-valuemin={0} aria-valuemax={100} aria-valuenow={Math.round(pct)}>
              <div className={cx("h-full rounded-full transition-[width]", tone)} style={{ width: `${Math.max(pct, data.used ? 1 : 0)}%` }} />
            </div>
          )}
          {pct >= 80 && data.limit !== null && (
            <p className={cx("mt-1.5 text-[12.5px]", pct >= 95 ? "text-danger" : "text-warn")}>
              {pct >= 100 ? t("Storage is full: new attachments can't be uploaded. Delete attachments you no longer need (deleting an item for good deletes its attachments), or ask your administrator to raise the limit.") : t("Storage is almost full. Delete attachments you no longer need (deleting an item for good deletes its attachments), or ask your administrator to raise the limit.")}
            </p>
          )}
          {named.length > 0 && (
            <ul className="mt-3 divide-y divide-line rounded-xl bg-card ring-1 ring-line">
              {named.map((b) => (
                <li key={b.vaultId} className="flex items-center gap-2.5 px-3 py-2 text-[13px]">
                  <VaultIcon icon={b.vault!.icon} color={b.vault!.color} size={18} />
                  <span className="min-w-0 flex-1 truncate">{b.vault!.name}</span>
                  <span className="text-[12px] text-fg2">
                    {formatBytes(b.used)} · {counts.file(b.count)}
                  </span>
                </li>
              ))}
            </ul>
          )}
        </>
      )}
    </section>
  );
}
