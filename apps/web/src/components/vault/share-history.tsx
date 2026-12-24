"use client";
import { useEffect, useState } from "react";
import { Link2, Link2Off } from "lucide-react";
import { shareStatus, t, tn, type ShareState, type ShareStatus } from "@openpassword/core";
import { Button, Spinner } from "@/components/ui";
import { Badge } from "@/components/ui/badge";
import { Modal } from "@/components/ui/modal";
import { toast, toastError } from "@/components/ui/toast";
import { api } from "@/lib/client";
import { copyText } from "@/lib/clipboard";
import { uiLocale } from "@/lib/locale";
import { revokeShare, shareUrl, useNeedsServer, useVault } from "@/lib/vault";
import { ui, useUI } from "./ui-store";

const when = (ts: number) => new Date(ts).toLocaleString(uiLocale(), { month: "short", day: "numeric", year: "numeric", hour: "numeric", minute: "2-digit" });

function StatusBadge({ status }: { status: ShareStatus }) {
  if (status === "active") return <Badge variant="success">{t("Active")}</Badge>;
  return <Badge variant="secondary">{status === "used" ? t("Already viewed") : status === "expired" ? t("Expired") : t("Link deleted")}</Badge>;
}

/** Every link this item was shared with that's still recorded: who it was for, how often it was opened, what became of it. */
export function ShareHistoryDialog() {
  const id = useUI((s) => s.shareHistoryId);
  const item = useVault((s) => (id ? s.items[id] : undefined));
  const noShare = useNeedsServer("share");
  const [states, setStates] = useState<Map<string, ShareState> | "failed" | null>(null);
  const [round, setRound] = useState(0);
  const [busy, setBusy] = useState<string | null>(null);
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    if (!id) return;
    let alive = true;
    api
      .myShares()
      .then((list) => alive && setStates(new Map(list.map((s) => [s.id, s]))))
      .catch(() => alive && setStates((s) => (s instanceof Map ? s : "failed")))
      .finally(() => alive && setNow(Date.now()));
    return () => {
      alive = false;
    };
  }, [id, round]);
  if (!item) return null;
  const shares = item.shares ?? [];
  const known = states instanceof Map ? states : new Map<string, ShareState>();
  return (
    <Modal open={!!id} onClose={() => ui.set({ shareHistoryId: null })} title={t("Sharing History")} width={560}>
      <div className="p-5" data-share-history>
        <p className="mb-3 text-[12.5px] text-fg2">{t("The last 20 links made for “{title}”. This list is kept with the item, so people you share its vault with see it too.", { title: item.title || t("Untitled") })}</p>
        {states === "failed" && <p className="mb-3 text-[12.5px] text-warn">{t("Can't reach the server: views aren't shown, and a link may have been deleted meanwhile.")}</p>}
        {!shares.length && <p className="py-8 text-center text-[13px] text-fg2">{t("This item hasn't been shared with a link.")}</p>}
        {shares.length > 0 && (
          <ul className="divide-y divide-line overflow-hidden rounded-xl bg-card ring-1 ring-line">
            {shares.map((s) => {
              const state = known.get(s.id);
              const status = shareStatus(s, state, now);
              return (
                <li key={s.id} className="flex items-start gap-3 px-4 py-3 text-[13px]" data-share={status}>
                  {status === "active" ? <Link2 size={16} className="mt-0.5 shrink-0 text-link" /> : <Link2Off size={16} className="mt-0.5 shrink-0 text-fg3" />}
                  <div className="min-w-0 flex-1">
                    <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
                      <span className="break-words font-medium">{s.emails.length ? s.emails.join(", ") : t("Anyone with the link")}</span>
                      <StatusBadge status={status} />
                      {s.oneTime && <span className="text-[12px] text-fg2">{t("one view")}</span>}
                    </div>
                    <div className="mt-1 text-[12px] leading-relaxed text-fg2">
                      <div>{t("Created {date}", { date: when(s.createdAt) })}</div>
                      {status !== "deleted" && <div>{s.expiresAt > now ? t("Expires {date}", { date: when(s.expiresAt) }) : t("Expired {date}", { date: when(s.expiresAt) })}</div>}
                      {states === null ? <Spinner size={12} /> : state ? <div>{state.views ? tn("Viewed {count} time", "Viewed {count} times", state.views) : t("Not viewed yet")}</div> : states !== "failed" && <div>{t("Made by someone else: only they can see its views.")}</div>}
                    </div>
                  </div>
                  {status === "active" && (
                    <div className="flex shrink-0 gap-1">
                      <Button size="sm" onClick={() => copyText(shareUrl(s), t("Link copied"))}>
                        {t("Copy Link")}
                      </Button>
                      <Button
                        size="sm"
                        variant="ghost"
                        className="text-danger"
                        disabled={!!noShare}
                        title={noShare ?? undefined}
                        loading={busy === s.id}
                        onClick={() => {
                          setBusy(s.id);
                          revokeShare(item, s.id)
                            .then(() => (toast(t("Link deleted")), setRound((n) => n + 1)))
                            .catch(toastError)
                            .finally(() => setBusy(null));
                        }}
                      >
                        {t("Delete")}
                      </Button>
                    </div>
                  )}
                </li>
              );
            })}
          </ul>
        )}
      </div>
    </Modal>
  );
}
