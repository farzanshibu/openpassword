"use client";
import { useEffect, useMemo, useRef, useState } from "react";
import { RefreshCw, ScrollText } from "lucide-react";
import type { ActivityEntry } from "@openpassword/core";
import { Button, cx } from "@/components/ui";
import { toastError } from "@/components/ui/toast";
import { api } from "@/lib/client";
import { useVault } from "@/lib/vault";
import { dayLabel, loadPeopleIndex, useLoad, useNow } from "./data";
import { EmptyState, ErrorState, Loading, PageHeader, Panel, Select } from "./kit";
import { ACTION_FILTERS, ActivityLine, useActivityContext } from "./activity-text";
import { t, tn } from "@openpassword/core";

const PAGE = 50;

interface Filters {
  action: string;
  userId: string;
}

interface Log {
  entries: ActivityEntry[];
  /** no more pages */
  done: boolean;
  /** first page for the current filters is loading */
  loading: boolean;
  /** next page is loading */
  more: boolean;
  error: unknown;
}

export function ActivityPage() {
  const index = useLoad(loadPeopleIndex);
  const vaults = useVault((s) => s.vaults);
  const ctx = useActivityContext(index.data, vaults);
  const now = useNow();
  const [filters, setFilters] = useState<Filters>({ action: "", userId: "" });
  const [log, setLog] = useState<Log>({ entries: [], done: false, loading: true, more: false, error: null });
  const request = useRef(0);

  useEffect(() => {
    const id = ++request.current;
    api.activity({ action: filters.action, userId: filters.userId, limit: PAGE }).then(
      (entries) => {
        if (request.current === id) setLog({ entries, done: entries.length < PAGE, loading: false, more: false, error: null });
      },
      (error: unknown) => {
        if (request.current === id) setLog((l) => ({ ...l, loading: false, more: false, error }));
      },
    );
  }, [filters]);

  const refetch = (patch: Partial<Filters> = {}) => {
    setLog((l) => ({ ...l, loading: true, error: null }));
    setFilters((f) => ({ ...f, ...patch }));
  };

  const loadMore = async () => {
    const last = log.entries.at(-1);
    if (!last) return;
    const id = request.current;
    setLog((l) => ({ ...l, more: true }));
    try {
      // +1 ms and de-duplicate, so entries that share the last timestamp aren't skipped.
      const page = await api.activity({ action: filters.action, userId: filters.userId, before: last.createdAt + 1, limit: PAGE });
      if (request.current !== id) return;
      setLog((l) => {
        const seen = new Set(l.entries.map((e) => e.id));
        const fresh = page.filter((e) => !seen.has(e.id));
        return { ...l, entries: [...l.entries, ...fresh], more: false, done: page.length < PAGE || fresh.length === 0 };
      });
    } catch (e) {
      if (request.current === id) setLog((l) => ({ ...l, more: false }));
      toastError(e);
    }
  };

  const days = useMemo(() => {
    const out: { label: string; entries: ActivityEntry[] }[] = [];
    for (const e of log.entries) {
      const label = dayLabel(e.createdAt, now || e.createdAt);
      if (out.at(-1)?.label !== label) out.push({ label, entries: [] });
      out.at(-1)!.entries.push(e);
    }
    return out;
  }, [log.entries, now]);

  const people = useMemo(() => [...(index.data?.members ?? [])].sort((a, b) => a.name.localeCompare(b.name)), [index.data]);
  const services = index.data?.services ?? [];
  const filtered = !!(filters.action || filters.userId);

  return (
    <>
      <PageHeader
        title={t("Activity log")}
        description={t("Sign-ins, changes to items and vaults, and administrative actions in your account. Item contents are end-to-end encrypted and never appear here.")}
      />

      <div className="mb-4 flex flex-wrap items-center gap-2">
        <Select aria-label={t("Filter by activity")} value={filters.action} onChange={(e) => refetch({ action: e.target.value })} className="w-full sm:w-60">
          {ACTION_FILTERS.map((f) => (
            <option key={f.value} value={f.value}>
              {t(f.label)}
            </option>
          ))}
        </Select>
        <Select aria-label={t("Filter by person")} value={filters.userId} onChange={(e) => refetch({ userId: e.target.value })} className="w-full sm:w-60">
          <option value="">{t("Everyone")}</option>
          {people.length > 0 && (
            <optgroup label={t("People")}>
              {people.map((m) => (
                <option key={m.id} value={m.id}>
                  {m.name} ({m.email})
                </option>
              ))}
            </optgroup>
          )}
          {services.length > 0 && (
            <optgroup label={t("Service accounts")}>
              {services.map((s) => (
                <option key={s.id} value={s.id}>
                  {s.name}
                </option>
              ))}
            </optgroup>
          )}
        </Select>
        {filtered && (
          <Button variant="ghost" onClick={() => refetch({ action: "", userId: "" })}>
            {t("Clear filters")}
          </Button>
        )}
        <span className="flex-1" />
        <Button icon={<RefreshCw size={14} className={log.loading && log.entries.length ? "animate-spin" : undefined} />} onClick={() => refetch()} disabled={log.loading}>
          {t("Refresh")}
        </Button>
      </div>

      <Panel flush>
        {log.error && !log.entries.length ? (
          <ErrorState error={log.error} onRetry={() => refetch()} what={t("the activity log")} />
        ) : log.loading && !log.entries.length ? (
          <Loading />
        ) : log.entries.length === 0 ? (
          <EmptyState icon={ScrollText} title={filtered ? t("No matching activity") : t("No activity yet")}>
            {filtered ? t("Try a different filter.") : t("Sign-ins, item changes and admin actions will show up here.")}
          </EmptyState>
        ) : (
          <div className={cx("transition-opacity", log.loading && "opacity-50")} aria-busy={log.loading}>
            {days.map((d) => (
              <section key={d.label + d.entries[0].id}>
                <h3 className="border-b border-line bg-card px-4 py-1.5 text-[12px] font-semibold text-fg2">{d.label}</h3>
                <ul>
                  {d.entries.map((e) => (
                    <ActivityLine key={e.id} entry={e} ctx={ctx} showIp />
                  ))}
                </ul>
              </section>
            ))}
            <div className="flex items-center justify-center gap-3 border-t border-line px-4 py-3 text-[12.5px] text-fg3">
              <span>{tn("Showing {count} event", "Showing {count} events", log.entries.length)}</span>
              {!log.done ? (
                <Button size="sm" loading={log.more} onClick={loadMore}>
                  {t("Load more")}
                </Button>
              ) : (
                <span>{`· ${t("That's everything")}`}</span>
              )}
            </div>
          </div>
        )}
      </Panel>
    </>
  );
}
