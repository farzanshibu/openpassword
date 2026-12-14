import { usageError } from "./errors.ts";

const UNITS: Record<string, number> = { s: 1_000, m: 60_000, h: 3_600_000, d: 86_400_000, w: 7 * 86_400_000 };

/** "90s", "30m", "1h30m", "7d", "2w" → milliseconds. A bare number is in `bareUnit` (minutes by default). */
export function parseDuration(s: string, bareUnit: keyof typeof UNITS = "m"): number {
  const t = s.trim().toLowerCase();
  if (/^\d+(\.\d+)?$/.test(t)) return Math.round(Number(t) * UNITS[bareUnit]);
  const re = /(\d+(?:\.\d+)?)\s*(seconds?|secs|sec|s|minutes?|mins|min|m|hours?|hrs|hr|h|days?|d|weeks?|w)/gy;
  let total = 0;
  let pos = 0;
  for (let m = re.exec(t); m; m = re.exec(t)) {
    total += Number(m[1]) * UNITS[m[2][0]];
    pos = re.lastIndex;
  }
  if (pos !== t.length || total <= 0) throw usageError(`Invalid duration "${s}"`, "Use something like 30s, 10m, 2h, 7d or 1h30m.");
  return Math.round(total);
}

export function formatDuration(ms: number): string {
  if (ms % 86_400_000 === 0) return `${ms / 86_400_000}d`;
  if (ms % 3_600_000 === 0) return `${ms / 3_600_000}h`;
  if (ms % 60_000 === 0) return `${ms / 60_000}m`;
  return `${Math.round(ms / 1000)}s`;
}
