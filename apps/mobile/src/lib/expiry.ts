/**
 * When to warn about dates in items (pure, tests/system.test.ts). The rules are core's itemExpiry(): each field's
 * alertDays, or 30 days for fields named like an expiry date.
 */
import { allFields, itemExpiry, t, tn, type Field, type Item } from "@openpassword/core";
import type { AlertEntry } from "../../modules/opw-system/src/OpwSystemModule";

const DAY = 86_400_000;
/** iOS keeps at most 64 scheduled notifications per app */
const LIMIT = 50;
/** the hour (local time) notifications arrive */
const HOUR = 9;
export const ALERT_CHOICES = [0, 7, 14, 30, 60, 90];

const only = (f: Field) => ({ sections: [{ id: "", title: "", fields: [f] }] });

/** The end of the field's day or month, ms; null when it isn't a (complete) date. */
export const dateOf = (f: Field): number | null => itemExpiry(only({ ...f, alertDays: 1e6 }))?.at ?? null;

/** How many days ahead this field warns: what was chosen, or core's default for its label (asked with a date that's tomorrow). */
export function alertDaysOf(f: Pick<Field, "type" | "label" | "alertDays">): number {
  if (f.alertDays !== undefined) return f.alertDays;
  const d = new Date(Date.now() + DAY);
  const value = `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, "0")}`;
  const probe: Field = { id: "", type: "monthYear", label: f.label, value };
  return itemExpiry(only(probe)) ? 30 : 0;
}

export const alertLabel = (days: number) => (days ? tn("1 day before", "{count} days before", days) : t("Off"));

const morning = (ms: number) => new Date(ms).setHours(HOUR, 0, 0, 0);

/** One notification when the warning period starts and one on the day itself. Values never appear; titles only if allowed. */
export function buildAlerts(items: Item[], accountId: string, o: { titles: boolean; now?: number }): AlertEntry[] {
  const now = o.now ?? Date.now();
  const out: AlertEntry[] = [];
  for (const item of items) {
    for (const f of allFields(item)) {
      if ((f.type !== "date" && f.type !== "monthYear") || !f.value) continue;
      const days = alertDaysOf(f);
      const at = days > 0 ? dateOf(f) : null;
      if (at === null || at < now) continue;
      const link = `openpassword://item?id=${encodeURIComponent(item.id)}&account=${encodeURIComponent(accountId)}`;
      // whole days between the two mornings (a clock change in between makes one of them 23 or 25 hours)
      const left = (from: number) => Math.round((morning(at) - from) / DAY);
      const start = new Date(at);
      start.setDate(start.getDate() - days);
      for (const [kind, when] of [["soon", morning(start.getTime())], ["today", morning(at)]] as const) {
        if (when <= now) continue;
        const n = left(when);
        out.push({
          id: `${item.id}:${f.id}:${kind}`,
          at: when,
          title: o.titles ? item.title || t("Untitled") : t("Expiry reminder"),
          body: o.titles
            ? n > 0
              ? tn("Expires in 1 day.", "Expires in {count} days.", n)
              : t("Expires today.")
            : n > 0
              ? tn("An item in OpenPassword expires in 1 day. Tap to see which.", "An item in OpenPassword expires in {count} days. Tap to see which.", n)
              : t("An item in OpenPassword expires today. Tap to see which."),
          link,
        });
      }
    }
  }
  return out.sort((a, b) => a.at - b.at || a.id.localeCompare(b.id)).slice(0, LIMIT);
}
