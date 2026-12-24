"use client";
import { useEffect, useMemo, useReducer, useState } from "react";
import { analyzeWatchtower, getPassword, sha1Hex, type Breach, type WatchtowerReport } from "@openpassword/core";
import { useVault } from "@/lib/vault";
import { usePrefs } from "@/lib/prefs";
import { loadZxcvbn, onStrengthReady, strengthOf } from "@/lib/strength";
import { api } from "@/lib/client";

// Shared caches across components
const pwnedCache = new Map<string, number>();
let breachCache: Breach[] | null = null;
const listeners = new Set<() => void>();
const notify = () => listeners.forEach((l) => l());

/** k-anonymity lookup: only the first 5 hex chars of the SHA-1 hash leave the device. */
async function checkPwned(passwords: string[]) {
  const todo = passwords.filter((p) => p && !pwnedCache.has(p));
  if (!todo.length) return;
  const byPrefix = new Map<string, { pw: string; suffix: string }[]>();
  for (const pw of todo) {
    const h = await sha1Hex(pw);
    const list = byPrefix.get(h.slice(0, 5)) ?? [];
    list.push({ pw, suffix: h.slice(5) });
    byPrefix.set(h.slice(0, 5), list);
  }
  await Promise.all(
    [...byPrefix].map(async ([prefix, list]) => {
      try {
        const res = await fetch(`https://api.pwnedpasswords.com/range/${prefix}`, { headers: { "Add-Padding": "true" } });
        const text = await res.text();
        const counts = new Map(text.split("\n").map((l) => l.trim().split(":") as [string, string]));
        for (const { pw, suffix } of list) pwnedCache.set(pw, Number(counts.get(suffix) ?? 0));
      } catch {
        /* offline: try again later */
      }
    }),
  );
  notify();
}

export function useWatchtower(enabled = true): WatchtowerReport | null {
  const items = useVault((s) => s.items);
  const wt = usePrefs((p) => p.watchtower);
  const [, bump] = useReducer((x: number) => x + 1, 0);
  const [ready, setReady] = useState(false);
  useEffect(() => {
    if (!enabled) return;
    listeners.add(bump);
    loadZxcvbn().then(() => setReady(true));
    const off = onStrengthReady(bump);
    return () => {
      listeners.delete(bump);
      off();
    };
  }, [enabled]);
  useEffect(() => {
    if (!enabled) return;
    if (wt.pwned) checkPwned(Object.values(items).filter((i) => !i.trashedAt && !i.template).map(getPassword));
    if (wt.breaches && !breachCache) {
      api.breaches().then((b) => {
        breachCache = b;
        notify();
      }).catch(() => {});
    }
  }, [enabled, items, wt.pwned, wt.breaches]);
  return useMemo(
    () =>
      enabled
        ? analyzeWatchtower(Object.values(items), {
            strengthOf,
            pwned: wt.pwned ? pwnedCache : undefined,
            breaches: wt.breaches ? (breachCache ?? []) : undefined,
            checkTwoFactor: wt.twoFactor,
            checkUnsecured: wt.unsecured,
          })
        : null,
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [enabled, items, wt, ready, pwnedCache.size, breachCache],
  );
}
