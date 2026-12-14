"use client";
import { useEffect, useMemo, useRef, useState } from "react";
import { Bot, Activity, ArrowDown, ArrowUp, ChartColumn, Eye, KeySquare, Link2, Lock, Plane, Share2, ShieldCheck } from "lucide-react";
import type { AdminReports, ItemUsageAction, MemberInfo } from "@openpassword/core";
import { useVault } from "@/lib/vault";
import { Avatar, Button, cx } from "@/components/ui";
import { VaultIcon } from "@/components/icons/vault-icon";
import { api } from "@/lib/client";
import { fullTime, loadMembers, loadVaultDirectory, relTime, useLoad, useNow } from "./data";
import { EmptyState, MfaBadge, PageHeader, Panel, Pending, RoleBadge, SignInBadge, StatTile, StateBadge, Table, Td, Th, Tr, Badge } from "./kit";
import { t, msg, tn } from "@openpassword/core";
import { uiLocale } from "@/lib/locale";

const loadReports = () => api.reports();
const DAYS = 30;

export function ReportsPage() {
  const { data, error, reload } = useLoad(loadReports);
  const people = useLoad(loadMembers);
  return (
    <>
      <PageHeader title={t("Reports")} description={t("Sign-in activity, account security, vault usage and sharing across your account.")} />
      {!data ? (
        <Panel>
          <Pending error={error} onRetry={reload} what={t("reports")} />
        </Panel>
      ) : (
        <div className="space-y-5">
          <SigninsPanel signins={data.signins} />
          {people.data && <SecurityTiles members={people.data} />}
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
            <StatTile label={t("Shared links created")} value={data.shares.created} sub={t("All time")} icon={Share2} />
            <StatTile label={t("Shared link views")} value={data.shares.viewed} sub={t("All time")} icon={Eye} />
            <StatTile label={t("Active shared links")} value={data.shares.active} sub={t("Can still be opened")} icon={Link2} />
          </div>
          <MembersReport members={data.members} people={people.data} />
          <VaultsReport vaults={data.vaults} />
          {data.itemUsage && <ItemUsageReport usage={data.itemUsage} people={people.data} />}
        </div>
      )}
    </>
  );
}

// ───────────────────────────── sign-ins chart ─────────────────────────────

interface Day {
  day: string; // YYYY-MM-DD (UTC, like the server)
  ok: number;
  failed: number;
}

const dayDate = (day: string) => new Date(day + "T00:00:00Z");
const shortDay = (day: string) => dayDate(day).toLocaleDateString(uiLocale(), { month: "short", day: "numeric", timeZone: "UTC" });
const longDay = (day: string) => dayDate(day).toLocaleDateString(uiLocale(), { weekday: "short", month: "short", day: "numeric", timeZone: "UTC" });

function lastDays(signins: AdminReports["signins"], now: number): Day[] {
  const by = new Map(signins.map((s) => [s.day, s]));
  const today = Date.UTC(new Date(now).getUTCFullYear(), new Date(now).getUTCMonth(), new Date(now).getUTCDate());
  return Array.from({ length: DAYS }, (_, i) => {
    const day = new Date(today - (DAYS - 1 - i) * 864e5).toISOString().slice(0, 10);
    const s = by.get(day);
    return { day, ok: s?.count ?? 0, failed: s?.failed ?? 0 };
  });
}

/** Round the axis up to a clean number with ~4 steps (1, 2, 5 × 10ⁿ). */
function niceScale(max: number): { top: number; step: number } {
  if (max <= 4) return { top: 4, step: 1 };
  const raw = max / 4;
  const mag = 10 ** Math.floor(Math.log10(raw));
  const step = [1, 2, 5, 10].map((m) => m * mag).find((s) => s >= raw) ?? 10 * mag;
  return { top: Math.ceil(max / step) * step, step };
}

/** Rect with a 4px rounded top (the data end) and a square base. */
function topRounded(x: number, y: number, w: number, h: number, r = 4) {
  const rr = Math.min(r, w / 2, h);
  return `M${x},${y + h}V${y + rr}Q${x},${y} ${x + rr},${y}H${x + w - rr}Q${x + w},${y} ${x + w},${y + rr}V${y + h}Z`;
}

const OK_FILL = "fill-[#0d5be9] dark:fill-[#4f8cff]";
const FAIL_FILL = "fill-[#d92d20] dark:fill-[#ff5a4f]";
const OK_BG = "bg-[#0d5be9] dark:bg-[#4f8cff]";
const FAIL_BG = "bg-[#d92d20] dark:bg-[#ff5a4f]";

function SigninsPanel({ signins }: { signins: AdminReports["signins"] }) {
  const now = useNow();
  const [table, setTable] = useState(false);
  const days = useMemo(() => (now ? lastDays(signins, now) : []), [signins, now]);
  const totals = days.reduce((t_, d) => ({ ok: t_.ok + d.ok, failed: t_.failed + d.failed }), { ok: 0, failed: 0 });

  return (
    <Panel
      title={t("Sign-ins")}
      description={t("Last 30 days (UTC)")}
      actions={
        <Button size="sm" variant="ghost" onClick={() => setTable(!table)} aria-pressed={table}>
          {table ? t("Show chart") : t("Show table")}
        </Button>
      }
    >
      <div className="mb-4 flex flex-wrap items-end gap-x-8 gap-y-3">
        <div>
          <div className="text-[12px] text-fg2">{t("Successful sign-ins")}</div>
          <div className="text-[22px] font-semibold tracking-tight">{totals.ok.toLocaleString(uiLocale())}</div>
        </div>
        <div>
          <div className="text-[12px] text-fg2">{t("Failed attempts")}</div>
          <div className="text-[22px] font-semibold tracking-tight">{totals.failed.toLocaleString(uiLocale())}</div>
        </div>
        <div className="ml-auto flex items-center gap-4 text-[12px] text-fg2" aria-hidden={table}>
          <span className="flex items-center gap-1.5">
            <span className={cx("h-2.5 w-2.5 rounded-sm", OK_BG)} /> {" "}{t("Successful")}
          </span>
          <span className="flex items-center gap-1.5">
            <span className={cx("h-2.5 w-2.5 rounded-sm", FAIL_BG)} /> {" "}{t("Failed")}
          </span>
        </div>
      </div>
      {table ? (
        <div className="max-h-80 overflow-y-auto rounded-lg ring-1 ring-line">
          <Table>
            <thead>
              <tr>
                <Th>{t("Day")}</Th>
                <Th align="right">{t("Successful")}</Th>
                <Th align="right">{t("Failed")}</Th>
              </tr>
            </thead>
            <tbody>
              {[...days].reverse().map((d) => (
                <tr key={d.day}>
                  <Td>{longDay(d.day)}</Td>
                  <Td align="right">{d.ok}</Td>
                  <Td align="right" className={d.failed ? "font-medium" : undefined}>
                    {d.failed}
                  </Td>
                </tr>
              ))}
            </tbody>
          </Table>
        </div>
      ) : totals.ok + totals.failed === 0 ? (
        <EmptyState icon={ChartColumn} title={t("No sign-ins in the last 30 days")} />
      ) : (
        <SigninChart days={days} />
      )}
    </Panel>
  );
}

function SigninChart({ days }: { days: Day[] }) {
  const ref = useRef<HTMLDivElement>(null);
  const [width, setWidth] = useState(0);
  const [hover, setHover] = useState<number | null>(null);

  useEffect(() => {
    const el = ref.current;
    if (!el) return;
    const ro = new ResizeObserver(([e]) => setWidth(Math.floor(e.contentRect.width)));
    ro.observe(el);
    return () => ro.disconnect();
  }, []);

  const H = 220;
  const pad = { top: 8, right: 4, bottom: 26, left: 34 };
  const plotW = Math.max(0, width - pad.left - pad.right);
  const plotH = H - pad.top - pad.bottom;
  const { top, step } = niceScale(Math.max(...days.map((d) => d.ok + d.failed)));
  const slot = plotW / days.length;
  const barW = Math.max(2, Math.min(24, slot - 4));
  const y = (v: number) => pad.top + plotH - (v / top) * plotH;
  const ticks = Array.from({ length: Math.round(top / step) + 1 }, (_, i) => i * step);
  const labelEvery = plotW < 420 ? 7 : 5;
  const GAP = 2;

  const tip = hover !== null ? days[hover] : null;
  const tipX = hover !== null ? pad.left + slot * hover + slot / 2 : 0;

  return (
    <div ref={ref} className="relative w-full select-none" style={{ height: H }} onPointerLeave={() => setHover(null)}>
      {width > 0 && (
        <svg width={width} height={H} role="img" aria-label={t("Sign-ins per day over the last {DAYS} days. Use the table view for exact values.", { DAYS })}>
          {ticks.map((t_) => (
            <g key={t_}>
              <line x1={pad.left} x2={width - pad.right} y1={y(t_) + 0.5} y2={y(t_) + 0.5} className="stroke-line" strokeWidth={1} />
              <text x={pad.left - 8} y={y(t_)} dy="0.32em" textAnchor="end" className="fill-fg3 text-[11px] tabular-nums">
                {t_.toLocaleString(uiLocale())}
              </text>
            </g>
          ))}
          {days.map((d, i) => {
            const x = pad.left + slot * i + (slot - barW) / 2;
            const okH = (d.ok / top) * plotH;
            const failH = (d.failed / top) * plotH;
            const base = pad.top + plotH;
            const both = d.ok > 0 && d.failed > 0;
            const failTop = base - okH - (both ? GAP : 0) - failH;
            const showLabel = (days.length - 1 - i) % labelEvery === 0;
            return (
              <g key={d.day}>
                {hover === i && <rect x={pad.left + slot * i} y={pad.top} width={slot} height={plotH} className="fill-black/[.04] dark:fill-white/[.05]" />}
                {d.ok > 0 && (both ? <rect x={x} y={base - okH} width={barW} height={okH} className={OK_FILL} /> : <path d={topRounded(x, base - okH, barW, okH)} className={OK_FILL} />)}
                {d.failed > 0 && <path d={topRounded(x, failTop, barW, failH)} className={FAIL_FILL} />}
                {showLabel && (
                  <text x={pad.left + slot * i + slot / 2} y={H - 8} textAnchor="middle" className="fill-fg3 text-[11px]">
                    {shortDay(d.day)}
                  </text>
                )}
                {/* hit target: the whole day column, not just the painted bar */}
                <rect
                  x={pad.left + slot * i}
                  y={pad.top}
                  width={slot}
                  height={plotH}
                  fill="transparent"
                  tabIndex={0}
                  aria-label={t("{longDay}: {ok} successful, {failed} failed", { longDay: longDay(d.day), ok: d.ok, failed: d.failed })}
                  onPointerEnter={() => setHover(i)}
                  onFocus={() => setHover(i)}
                  onBlur={() => setHover(null)}
                  className="outline-none"
                />
              </g>
            );
          })}
        </svg>
      )}
      {tip && (
        <div
          className="pointer-events-none absolute top-1 z-10 min-w-[140px] -translate-x-1/2 rounded-lg bg-elev px-3 py-2 text-[12px] shadow-pop ring-1 ring-line"
          style={{ left: Math.min(Math.max(tipX, 76), Math.max(76, width - 76)) }}
          role="status"
        >
          <div className="mb-1 text-fg2">{longDay(tip.day)}</div>
          <div className="flex items-center gap-2">
            <span className={cx("h-0.5 w-3 rounded-full", OK_BG)} />
            <span className="font-semibold tabular-nums text-fg">{tip.ok}</span>
            <span className="text-fg2">{t("successful")}</span>
          </div>
          <div className="flex items-center gap-2">
            <span className={cx("h-0.5 w-3 rounded-full", FAIL_BG)} />
            <span className="font-semibold tabular-nums text-fg">{tip.failed}</span>
            <span className="text-fg2">{t("failed")}</span>
          </div>
        </div>
      )}
    </div>
  );
}

// ───────────────────────────── security ─────────────────────────────

function SecurityTiles({ members }: { members: MemberInfo[] }) {
  const active = members.filter((m) => m.state === "active");
  const password = active.filter((m) => m.authMethod === "password");
  const with2fa = password.filter((m) => m.mfaEnabled).length;
  const sso = active.length - password.length;
  const pct = password.length ? Math.round((with2fa / password.length) * 100) : null;
  return (
    <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
      <StatTile
        label={t("Two-factor authentication")}
        value={pct === null ? "—" : `${pct}%`}
        sub={password.length ? tn("{with2fa} of {count} person who signs in with a password", "{with2fa} of {count} people who sign in with a password", password.length, { with2fa }) : t("Nobody signs in with a password")}
        icon={ShieldCheck}
        tone={pct !== null && pct < 100 ? "warn" : undefined}
        href="/admin/people"
      />
      <StatTile label={t("Single sign-on")} value={sso} sub={sso === 1 ? t("Person who signs in with SSO") : t("People who sign in with SSO")} icon={KeySquare} />
      <StatTile label={t("Travel Mode")} value={active.filter((m) => m.travelMode).length} sub={t("People in Travel Mode right now")} icon={Plane} />
    </div>
  );
}

// ───────────────────────────── members ─────────────────────────────

type MemberKey = "name" | "role" | "lastAuthAt" | "vaults" | "sessions";
const ROLE_ORDER = { owner: 0, admin: 1, member: 2, guest: 3 } as const;

function MembersReport({ members, people }: { members: AdminReports["members"]; people: MemberInfo[] | undefined }) {
  const now = useNow();
  const byId = useMemo(() => new Map((people ?? []).map((m) => [m.id, m])), [people]);
  const [sort, setSort] = useState<{ key: MemberKey; dir: 1 | -1 }>({ key: "name", dir: 1 });

  const sorted = useMemo(() => {
    const val = (m: AdminReports["members"][number]) =>
      sort.key === "name" ? m.name.toLowerCase() : sort.key === "role" ? ROLE_ORDER[m.role] : sort.key === "lastAuthAt" ? (m.lastAuthAt ?? 0) : m[sort.key];
    return [...members].sort((a, b) => {
      const va = val(a);
      const vb = val(b);
      return (va < vb ? -1 : va > vb ? 1 : 0) * sort.dir;
    });
  }, [members, sort]);

  const head = (key: MemberKey, label: string, align?: "right", className?: string) => (
    <Th align={align} className={className}>
      <button
        onClick={() => setSort((s) => ({ key, dir: s.key === key ? (-s.dir as 1 | -1) : key === "name" || key === "role" ? 1 : -1 }))}
        className={cx("inline-flex items-center gap-1 hover:text-fg", sort.key === key && "text-fg")}
        aria-label={t("Sort by {label}", { label })}
      >
        {label}
        {sort.key === key && (sort.dir === 1 ? <ArrowUp size={12} /> : <ArrowDown size={12} />)}
      </button>
    </Th>
  );

  return (
    <Panel flush title={t("People")} description={tn("{count} person — vault access and devices currently signed in", "{count} people — vault access and devices currently signed in", members.length)}>
      {members.length === 0 ? (
        <EmptyState icon={ChartColumn} title={t("No people yet")} />
      ) : (
        <Table>
          <thead>
            <tr>
              {head("name", t("Name"))}
              {head("role", t("Role"), undefined, "hidden md:table-cell")}
              <Th className="hidden sm:table-cell">{t("Status")}</Th>
              <Th className="hidden lg:table-cell">{t("Sign-in")}</Th>
              {head("lastAuthAt", t("Last sign-in"), undefined, "hidden sm:table-cell")}
              {head("vaults", t("Vaults"), "right")}
              {head("sessions", t("Sessions"), "right")}
            </tr>
          </thead>
          <tbody>
            {sorted.map((m) => (
              <Tr key={m.id}>
                <Td className="max-w-[280px]">
                  <div className="flex items-center gap-2.5">
                    <Avatar name={m.name} color={byId.get(m.id)?.avatarColor ?? "#6b7280"} size={26} />
                    <div className="min-w-0">
                      <div className="truncate font-medium">{m.name}</div>
                      <div className="truncate text-[12px] text-fg2">{m.email}</div>
                    </div>
                  </div>
                </Td>
                <Td className="hidden md:table-cell">
                  <RoleBadge role={m.role} />
                </Td>
                <Td className="hidden sm:table-cell">
                  <StateBadge state={m.state} />
                </Td>
                <Td className="hidden lg:table-cell">
                  {byId.get(m.id) && (
                    <div className="flex gap-1">
                      <SignInBadge method={byId.get(m.id)!.authMethod} />
                      {byId.get(m.id)!.authMethod === "password" && <MfaBadge on={byId.get(m.id)!.mfaEnabled} />}
                    </div>
                  )}
                </Td>
                <Td className="hidden whitespace-nowrap text-fg2 sm:table-cell">
                  <span title={m.lastAuthAt ? fullTime(m.lastAuthAt) : undefined}>{relTime(m.lastAuthAt, now)}</span>
                </Td>
                <Td align="right">{m.vaults}</Td>
                <Td align="right">{m.sessions}</Td>
              </Tr>
            ))}
          </tbody>
        </Table>
      )}
    </Panel>
  );
}

// ───────────────────────────── vaults ─────────────────────────────

function VaultsReport({ vaults }: { vaults: AdminReports["vaults"] }) {
  const now = useNow();
  const dir = useLoad(loadVaultDirectory);
  const attrs = useMemo(() => new Map((dir.data ?? []).map((v) => [v.id, v.attrs])), [dir.data]);
  const sorted = useMemo(() => [...vaults].sort((a, b) => b.items - a.items || b.members - a.members), [vaults]);

  return (
    <Panel flush title={t("Shared vaults")} description={t("Items and people in each shared vault")}>
      {vaults.length === 0 ? (
        <EmptyState icon={Lock} title={t("No shared vaults yet")} />
      ) : (
        <Table>
          <thead>
            <tr>
              <Th>{t("Vault")}</Th>
              <Th className="hidden sm:table-cell">{t("Type")}</Th>
              <Th align="right">{t("Items")}</Th>
              <Th align="right">{t("People")}</Th>
              <Th className="hidden md:table-cell">{t("Last updated")}</Th>
            </tr>
          </thead>
          <tbody>
            {sorted.map((v) => {
              const a = attrs.get(v.id);
              return (
                <Tr key={v.id}>
                  <Td className="max-w-[300px]">
                    <div className="flex items-center gap-2.5">
                      {a ? (
                        <VaultIcon icon={a.icon} color={a.color} size={26} />
                      ) : (
                        <span className="flex h-[26px] w-[26px] shrink-0 items-center justify-center rounded-full bg-card text-fg3 ring-1 ring-line">
                          <Lock size={12} />
                        </span>
                      )}
                      <span className={a ? "truncate font-medium" : "truncate italic text-fg2"}>{a ? a.name : dir.data ? t("Vault you don't have access to") : "…"}</span>
                    </div>
                  </Td>
                  <Td className="hidden sm:table-cell">
                    <Badge tone={v.type === "everyone" ? "accent" : "neutral"}>{v.type === "everyone" ? t("Everyone") : t("Shared")}</Badge>
                  </Td>
                  <Td align="right">{v.items.toLocaleString(uiLocale())}</Td>
                  <Td align="right">{v.members}</Td>
                  <Td className="hidden whitespace-nowrap text-fg2 md:table-cell">
                    <span title={fullTime(v.updatedAt)}>{relTime(v.updatedAt, now)}</span>
                  </Td>
                </Tr>
              );
            })}
          </tbody>
        </Table>
      )}
    </Panel>
  );
}

// ───────────────────────────── item usage ─────────────────────────────

export const USAGE_LABEL: Record<ItemUsageAction, string> = { open: msg("Opened"), reveal: msg("Revealed"), copy: msg("Copied"), fill: msg("Filled"), share: msg("Shared"), export: msg("Exported"), print: msg("Printed") };

/**
 * Item usage reported by the apps (last 30 days). Titles are end-to-end encrypted: they're shown for items this
 * administrator can open, and as "an item in <vault>" otherwise.
 */
function ItemUsageReport({ usage, people }: { usage: NonNullable<AdminReports["itemUsage"]>; people: MemberInfo[] | undefined }) {
  const now = useNow();
  const items = useVault((s) => s.items);
  const vaults = useVault((s) => s.vaults);
  const reporting = useVault((s) => s.policies.itemUsageReporting);
  const dir = useLoad(loadVaultDirectory);
  const vaultName = (id: string) => vaults.find((v) => v.id === id)?.name ?? dir.data?.find((v) => v.id === id)?.attrs?.name ?? null;
  const total = Object.values(usage.byAction).reduce((a, b) => a + (b ?? 0), 0);
  const byId = new Map((people ?? []).map((p) => [p.id, p]));
  return (
    <Panel
      flush
      title={t("Item usage")}
      description={reporting ? t("Reported by OpenPassword's apps in the last {DAYS} days: opening, revealing, copying, filling, sharing, exporting and printing items.", { DAYS }) : t("Reported by OpenPassword's apps in the last {DAYS} days: opening, revealing, copying, filling, sharing, exporting and printing items. Reporting is turned off in Policies.", { DAYS })}
    >
      {total === 0 ? (
        <EmptyState icon={Activity} title={t("No item usage reported yet")}>
          {reporting ? t("Usage appears here as people use items.") : t("Turn on “Report item usage” in Policies.")}
        </EmptyState>
      ) : (
        <div className="space-y-4 p-4">
          <div className="flex flex-wrap gap-2">
            {(Object.keys(USAGE_LABEL) as ItemUsageAction[])
              .filter((a) => usage.byAction[a])
              .map((a) => (
                <span key={a} className="rounded-full bg-card px-2.5 py-1 text-[12.5px] ring-1 ring-line">
                  {t(USAGE_LABEL[a])} <b className="font-semibold">{usage.byAction[a]!.toLocaleString(uiLocale())}</b>
                </span>
              ))}
          </div>
          <div className="grid gap-4 lg:grid-cols-2">
            <div>
              <h4 className="mb-1.5 text-[12px] font-semibold uppercase tracking-wide text-fg2">{t("Most used items")}</h4>
              <ul className="divide-y divide-line overflow-hidden rounded-lg ring-1 ring-line">
                {usage.topItems.map((t_) => {
                  const it = items[t_.itemId];
                  const vn = vaultName(t_.vaultId);
                  return (
                    <li key={t_.itemId} className="flex items-center gap-2.5 px-3 py-2 text-[13px]">
                      <span className={cx("min-w-0 flex-1 truncate", !it && "italic text-fg2")}>
                        {it ? it.title || t("Untitled") : vn ? t("An item in {vn}", { vn }) : t("An item you can't open")}
                      </span>
                      <span className="text-[12px] text-fg2" title={fullTime(t_.lastAt)}>
                        {t_.count.toLocaleString(uiLocale())} · {relTime(t_.lastAt, now)}
                      </span>
                    </li>
                  );
                })}
              </ul>
            </div>
            <div>
              <h4 className="mb-1.5 text-[12px] font-semibold uppercase tracking-wide text-fg2">{t("By person")}</h4>
              <ul className="divide-y divide-line overflow-hidden rounded-lg ring-1 ring-line">
                {(usage.byMember as ((typeof usage.byMember)[number] & { serviceAccount?: string })[]).map((m) => {
                  const p = byId.get(m.userId);
                  return (
                    <li key={m.userId} className="flex items-center gap-2.5 px-3 py-2 text-[13px]">
                      {p && <Avatar name={p.name} color={p.avatarColor} size={22} />}
                      {m.serviceAccount !== undefined && <Bot size={14} className="shrink-0 text-fg2" aria-label={t("Service account")} />}
                      <span className="min-w-0 flex-1 truncate">{p?.name ?? m.serviceAccount ?? t("Someone who left")}</span>
                      <span className="text-[12px] text-fg2" title={fullTime(m.lastAt)}>
                        {m.count.toLocaleString(uiLocale())} · {relTime(m.lastAt, now)}
                      </span>
                    </li>
                  );
                })}
              </ul>
            </div>
          </div>
          <p className="text-[12px] text-fg3">{t("Item usage is reported by the apps, so a modified app could leave things out. SIEM tools can read it, with sign-ins and the activity log, through the Events API (Integrations).")}</p>
        </div>
      )}
    </Panel>
  );
}
