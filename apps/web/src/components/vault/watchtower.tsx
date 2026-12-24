"use client";
import { useEffect, useState } from "react";
import { ChevronRight, KeyRound, Lock, ShieldAlert, ShieldCheck, Smartphone, Timer, Unlock, Repeat, Globe, CopyCheck } from "lucide-react";
import { WATCHTOWER_META, type WatchtowerKind, tn } from "@openpassword/core";
import { InfoTip, Toggle, cx } from "@/components/ui";
import { Skeleton } from "@/components/ui/skeleton";
import { setPrefs, usePrefs } from "@/lib/prefs";
import { navigate } from "@/lib/router";
import { useWatchtower } from "./use-watchtower";
import { t } from "@openpassword/core";

const ORDER: { kind: WatchtowerKind; icon: typeof ShieldAlert; pref?: keyof ReturnType<typeof usePrefs.getState>["watchtower"] }[] = [
  { kind: "compromised", icon: ShieldAlert, pref: "breaches" },
  { kind: "vulnerable", icon: Unlock, pref: "pwned" },
  { kind: "reused", icon: Repeat },
  { kind: "weak", icon: KeyRound },
  { kind: "unsecured", icon: Globe, pref: "unsecured" },
  { kind: "twoFactor", icon: Smartphone, pref: "twoFactor" },
  { kind: "expiring", icon: Timer },
  { kind: "duplicate", icon: CopyCheck },
];

function Gauge({ score, label }: { score: number; label: string }) {
  // start empty, then fill, so the dial sweeps up when the page opens
  const [shown, setShown] = useState(false);
  useEffect(() => {
    const id = requestAnimationFrame(() => setShown(true));
    return () => cancelAnimationFrame(id);
  }, []);
  const r = 78;
  const c = Math.PI * r;
  const frac = Math.max(0, Math.min(1, score / 1000));
  const color = score >= 850 ? "var(--success)" : score >= 550 ? "#a3d156" : score >= 400 ? "var(--warn)" : "var(--danger)";
  return (
    <div className="relative h-[110px] w-[190px]">
      <svg viewBox="0 0 190 110" className="h-full w-full" aria-hidden>
        <path d={`M 17 95 A ${r} ${r} 0 0 1 173 95`} fill="none" stroke="var(--line-strong)" strokeWidth="12" strokeLinecap="round" />
        <path d={`M 17 95 A ${r} ${r} 0 0 1 173 95`} fill="none" stroke={color} strokeWidth="12" strokeLinecap="round" strokeDasharray={c} strokeDashoffset={c * (1 - (shown ? frac : 0))} style={{ transition: "stroke-dashoffset 1s cubic-bezier(0.22, 1, 0.36, 1)" }} />
      </svg>
      <div className="absolute inset-x-0 bottom-1 text-center">
        <div className="text-[34px] font-bold leading-none tabular-nums">{score}</div>
        <div className="mt-1 text-[13px] font-semibold" style={{ color }}>
          {label}
        </div>
      </div>
    </div>
  );
}

function Bar({ label, value }: { label: string; value: number }) {
  const color = value >= 85 ? "var(--success)" : value >= 60 ? "#a3d156" : value >= 40 ? "var(--warn)" : "var(--danger)";
  return (
    <div>
      <div className="flex justify-between text-[12.5px]">
        <span className="text-fg2">{label}</span>
        <span className="font-medium tabular-nums">{value}%</span>
      </div>
      <div className="mt-1 h-1.5 overflow-hidden rounded-full bg-line">
        <div className="animate-bar h-full rounded-full transition-all" style={{ width: `${value}%`, background: color }} />
      </div>
    </div>
  );
}

export function WatchtowerOverview() {
  const report = useWatchtower(true);
  const wt = usePrefs((p) => p.watchtower);
  if (!report) return <WatchtowerSkeleton />;
  const total = ORDER.reduce((n, o) => n + new Set(report.alerts[o.kind].map((i) => i.id)).size, 0);
  return (
    <div className="h-full overflow-y-auto bg-pane">
      <div className="mx-auto max-w-[880px] px-6 pb-16 pt-8">
        <div className="flex items-center gap-3">
          <ShieldCheck size={26} className="text-accent" />
          <h1 className="text-[24px] font-bold">{t("Watchtower")}</h1>
          <InfoTip side="right">{t("Watchtower checks your items for security problems. All checks run on this device; only anonymized hash prefixes are sent when breach checks are on.")}</InfoTip>
        </div>

        <section className="mt-6 flex flex-col items-center gap-6 rounded-2xl bg-card p-6 ring-1 ring-line sm:flex-row">
          <Gauge score={report.score} label={t(report.label)} />
          <div className="w-full flex-1 space-y-3">
            <Bar label={t("Password Strength")} value={report.breakdown.strength} />
            <Bar label={t("Security")} value={report.breakdown.security} />
            <Bar label={t("Maintenance")} value={report.breakdown.maintenance} />
            <p className="pt-1 text-[12.5px] text-fg2">
              {tn("{count} password checked", "{count} passwords checked", report.passwordCount)} · {total ? tn("{count} item needs attention", "{count} items need attention", total) : t("No problems found")}
              {report.socialLoginCount > 0 && (
                <span className="mt-0.5 block text-fg3">
                  {tn("{count} login signs in with another account (like Google or Apple) and has no password to check.", "{count} logins sign in with another account (like Google or Apple) and have no password to check.", report.socialLoginCount)}
                </span>
              )}
            </p>
          </div>
        </section>

        <div className="stagger mt-6 grid gap-3 sm:grid-cols-2">
          {ORDER.map(({ kind, icon: Icon, pref }) => {
            const meta = WATCHTOWER_META[kind];
            const count = new Set(report.alerts[kind].map((i) => i.id)).size;
            const enabled = !pref || wt[pref];
            return (
              <div key={kind} className={cx("flex flex-col rounded-xl bg-card p-4 ring-1 ring-line", !enabled && "opacity-70")}>
                <div className="flex items-start gap-3">
                  <span
                    className={cx(
                      "flex size-9 shrink-0 items-center justify-center rounded-lg",
                      !enabled || !count ? "bg-success/15 text-success" : meta.severity === "high" ? "bg-danger/15 text-danger" : meta.severity === "medium" ? "bg-warn/15 text-warn" : "bg-accent/15 text-link",
                    )}
                  >
                    {enabled && !count ? <Lock size={17} /> : <Icon size={17} />}
                  </span>
                  <div className="min-w-0 flex-1">
                    <div className="flex items-center justify-between gap-2">
                      <h2 className="flex items-center gap-1.5 text-[14.5px] font-semibold">
                        {t(meta.title)}
                        <InfoTip>{t(meta.description)}</InfoTip>
                      </h2>
                      {enabled && <span className={cx("text-[20px] font-bold tabular-nums", count ? "" : "text-success")}>{count}</span>}
                    </div>
                  </div>
                </div>
                <div className="mt-3 flex items-center justify-between">
                  {pref ? (
                    <label className="flex items-center gap-2 text-[12px] text-fg2">
                      <Toggle checked={wt[pref]} onChange={(v) => setPrefs((p) => ({ watchtower: { ...p.watchtower, [pref]: v } }))} label={t("Check {title}", { title: t(meta.title) })} />
                      {kind === "vulnerable" ? t("Check with Have I Been Pwned") : kind === "compromised" ? t("Check breach reports") : t("Enabled")}
                    </label>
                  ) : (
                    <span />
                  )}
                  {enabled && count > 0 && (
                    <button onClick={() => navigate({ view: { kind: "watchtower", issue: kind } })} className="flex items-center gap-0.5 text-[13px] font-medium text-link hover:underline">
                      {t("Review")}{" "} <ChevronRight size={14} />
                    </button>
                  )}
                </div>
              </div>
            );
          })}
        </div>
      </div>
    </div>
  );
}

function WatchtowerSkeleton() {
  return (
    <div className="h-full overflow-y-auto bg-pane" aria-busy="true" aria-label={t("Loading Watchtower")}>
      <div className="mx-auto max-w-[880px] px-6 pb-16 pt-8">
        <Skeleton className="h-8 w-48" />
        <Skeleton className="mt-3 h-4 w-3/4" />
        <Skeleton className="mt-6 h-[158px] rounded-2xl" />
        <div className="stagger mt-6 grid gap-3 sm:grid-cols-2">
          {[0, 1, 2, 3, 4, 5].map((i) => (
            <Skeleton key={i} className="h-[132px] rounded-xl" />
          ))}
        </div>
      </div>
    </div>
  );
}
