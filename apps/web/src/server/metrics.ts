import "server-only";
import fs from "node:fs";
import path from "node:path";
import { DATA_DIR, DB_FILE, SCHEMA_VERSION, one } from "./db";
import { APP_VERSION } from "./version";

/**
 * In-process metrics, served in the Prometheus text format by GET /api/metrics (see app/api/metrics).
 * Counters start at zero when the server starts, as Prometheus expects.
 */

const BUCKETS = [0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10];

interface Histogram {
  counts: number[]; // per bucket (not cumulative), plus +Inf at the end
  sum: number;
  count: number;
}

interface Registry {
  requests: Map<string, number>; // `${route}\t${method}\t${status}`
  latency: Map<string, Histogram>; // route
  signins: Map<string, number>; // method
  signinFailures: Map<string, number>; // step
  syncs: Map<string, number>; // full | delta
  syncItems: Map<string, number>; // full | delta
  rateLimited: Map<string, number>; // route
  attachmentUploads: number;
  quotaRejections: number;
}

const g = globalThis as unknown as { __opwMetrics?: Registry };
const reg: Registry = (g.__opwMetrics ??= {
  requests: new Map(),
  latency: new Map(),
  signins: new Map(),
  signinFailures: new Map(),
  syncs: new Map(),
  syncItems: new Map(),
  rateLimited: new Map(),
  attachmentUploads: 0,
  quotaRejections: 0,
});

const inc = (m: Map<string, number>, k: string, by = 1) => m.set(k, (m.get(k) ?? 0) + by);

/** Called by the route() wrapper for every API request. `route` is the route pattern, e.g. /api/items/[id]. */
export function observeRequest(route: string, method: string, status: number, seconds: number) {
  inc(reg.requests, `${route}\t${method}\t${status}`);
  let h = reg.latency.get(route);
  if (!h) reg.latency.set(route, (h = { counts: new Array(BUCKETS.length + 1).fill(0), sum: 0, count: 0 }));
  const i = BUCKETS.findIndex((b) => seconds <= b);
  h.counts[i < 0 ? BUCKETS.length : i]++;
  h.sum += seconds;
  h.count++;
  if (status === 429) inc(reg.rateLimited, route);
  if (status === 401 && route === "/api/auth/srp/verify") inc(reg.signinFailures, "password");
  if (status === 401 && route === "/api/auth/mfa") inc(reg.signinFailures, "two_factor");
}

export const countSignin = (method: string) => inc(reg.signins, method === "sso" ? "sso" : "password");
export function countSync(kind: "full" | "delta", items: number) {
  inc(reg.syncs, kind);
  inc(reg.syncItems, kind, items);
}
export const countUpload = () => void reg.attachmentUploads++;
export const countQuotaRejection = () => void reg.quotaRejections++;

// ───────────────────────────── exposition ─────────────────────────────

const esc = (v: string) => v.replace(/\\/g, "\\\\").replace(/\n/g, "\\n").replace(/"/g, '\\"');
const labels = (l: Record<string, string | number>) => {
  const parts = Object.entries(l).map(([k, v]) => `${k}="${esc(String(v))}"`);
  return parts.length ? `{${parts.join(",")}}` : "";
};
const num = (n: number) => (Number.isFinite(n) ? String(Math.round(n * 1e6) / 1e6) : n > 0 ? "+Inf" : "NaN");

class Out {
  lines: string[] = [];
  metric(name: string, type: "counter" | "gauge" | "histogram", help: string) {
    this.lines.push(`# HELP ${name} ${help}`, `# TYPE ${name} ${type}`);
    return this;
  }
  sample(name: string, value: number, l: Record<string, string | number> = {}) {
    this.lines.push(`${name}${labels(l)} ${num(value)}`);
    return this;
  }
}

function fileSize(p: string): number {
  try {
    return fs.statSync(p).size;
  } catch {
    return 0;
  }
}

/** Last successful backup, from the status file scripts/backup.mjs writes into the data directory. */
export function lastBackup(): { at: number; file?: string } | null {
  try {
    const s = JSON.parse(fs.readFileSync(path.join(DATA_DIR, "backup-status.json"), "utf8")) as { lastSuccess?: string; lastFile?: string };
    const at = s.lastSuccess ? Date.parse(s.lastSuccess) : NaN;
    return Number.isFinite(at) ? { at, file: s.lastFile } : null;
  } catch {
    return null;
  }
}

export function renderMetrics(): string {
  const o = new Out();
  const now = Date.now();

  o.metric("opw_build_info", "gauge", "Version of the running server and its database schema.").sample("opw_build_info", 1, {
    version: APP_VERSION,
    schema: SCHEMA_VERSION,
    node: process.version,
  });

  o.metric("opw_http_requests_total", "counter", "API requests by route pattern, method and status code.");
  for (const [k, v] of [...reg.requests].sort()) {
    const [route, method, status] = k.split("\t");
    o.sample("opw_http_requests_total", v, { route, method, status });
  }
  o.metric("opw_http_request_duration_seconds", "histogram", "API request latency by route pattern.");
  for (const [route, h] of [...reg.latency].sort(([a], [b]) => a.localeCompare(b))) {
    let cum = 0;
    BUCKETS.forEach((b, i) => {
      cum += h.counts[i];
      o.sample("opw_http_request_duration_seconds_bucket", cum, { route, le: b });
    });
    o.sample("opw_http_request_duration_seconds_bucket", h.count, { route, le: "+Inf" });
    o.sample("opw_http_request_duration_seconds_sum", h.sum, { route });
    o.sample("opw_http_request_duration_seconds_count", h.count, { route });
  }
  o.metric("opw_rate_limited_total", "counter", "Requests refused by a rate limit (429), by route pattern.");
  for (const [route, v] of reg.rateLimited) o.sample("opw_rate_limited_total", v, { route });

  o.metric("opw_signins_total", "counter", "Successful sign-ins (sessions created) by method.");
  for (const m of ["password", "sso"]) o.sample("opw_signins_total", reg.signins.get(m) ?? 0, { method: m });
  o.metric("opw_signin_failures_total", "counter", "Failed sign-in attempts by step (wrong password/Secret Key, wrong two-factor code).");
  for (const s of ["password", "two_factor"]) o.sample("opw_signin_failures_total", reg.signinFailures.get(s) ?? 0, { step: s });

  o.metric("opw_syncs_total", "counter", "Vault syncs served (full = everything, delta = changes since the last sync).");
  for (const k of ["full", "delta"]) o.sample("opw_syncs_total", reg.syncs.get(k) ?? 0, { type: k });
  o.metric("opw_sync_items_total", "counter", "Item records sent by syncs.");
  for (const k of ["full", "delta"]) o.sample("opw_sync_items_total", reg.syncItems.get(k) ?? 0, { type: k });

  o.metric("opw_attachment_uploads_total", "counter", "Attachments uploaded.").sample("opw_attachment_uploads_total", reg.attachmentUploads);
  o.metric("opw_attachment_quota_rejections_total", "counter", "Uploads refused because the account's attachment quota was reached.").sample(
    "opw_attachment_quota_rejections_total",
    reg.quotaRejections,
  );

  // Database state (cheap indexed counts).
  const count = (sql: string, ...p: number[]) => one<{ n: number }>(sql, ...p)?.n ?? 0;
  o.metric("opw_sessions_active", "gauge", "Sessions that haven't expired or been signed out.").sample(
    "opw_sessions_active",
    count("SELECT COUNT(*) n FROM sessions WHERE expires_at > ?", now),
  );
  o.metric("opw_sessions_seen_24h", "gauge", "Sessions used in the last 24 hours.").sample(
    "opw_sessions_seen_24h",
    count("SELECT COUNT(*) n FROM sessions WHERE expires_at > ? AND last_seen_at > ?", now, now - 864e5),
  );
  o.metric("opw_accounts", "gauge", "Accounts (individual, family or team).").sample("opw_accounts", count("SELECT COUNT(*) n FROM accounts"));
  o.metric("opw_users", "gauge", "People and service accounts.").sample("opw_users", count("SELECT COUNT(*) n FROM users"));
  o.metric("opw_vaults", "gauge", "Vaults.").sample("opw_vaults", count("SELECT COUNT(*) n FROM vaults"));
  o.metric("opw_items", "gauge", "Items (not permanently deleted).").sample("opw_items", count("SELECT COUNT(*) n FROM items WHERE deleted = 0"));

  const files = one<{ n: number; bytes: number }>("SELECT COUNT(*) n, COALESCE(SUM(size), 0) bytes FROM files") ?? { n: 0, bytes: 0 };
  o.metric("opw_attachments", "gauge", "Stored attachments.").sample("opw_attachments", files.n);
  o.metric("opw_attachment_bytes", "gauge", "Total size of stored (encrypted) attachments.").sample("opw_attachment_bytes", files.bytes);

  o.metric("opw_database_size_bytes", "gauge", "Size of the SQLite database, by file (main database and write-ahead log).");
  o.sample("opw_database_size_bytes", fileSize(DB_FILE), { file: "db" });
  o.sample("opw_database_size_bytes", fileSize(DB_FILE + "-wal"), { file: "wal" });

  const backup = lastBackup();
  o.metric("opw_backup_last_success_timestamp_seconds", "gauge", "When the last successful backup finished (absent until the first one).");
  o.metric("opw_backup_age_seconds", "gauge", "Seconds since the last successful backup (absent until the first one).");
  if (backup) {
    o.sample("opw_backup_last_success_timestamp_seconds", backup.at / 1000);
    o.sample("opw_backup_age_seconds", Math.max(0, (now - backup.at) / 1000));
  }

  const mem = process.memoryUsage();
  const cpu = process.cpuUsage();
  o.metric("process_cpu_seconds_total", "counter", "User and system CPU time.").sample("process_cpu_seconds_total", (cpu.user + cpu.system) / 1e6);
  o.metric("process_resident_memory_bytes", "gauge", "Resident memory.").sample("process_resident_memory_bytes", mem.rss);
  o.metric("nodejs_heap_used_bytes", "gauge", "V8 heap in use.").sample("nodejs_heap_used_bytes", mem.heapUsed);
  o.metric("process_start_time_seconds", "gauge", "When the server process started.").sample(
    "process_start_time_seconds",
    Math.round((now - process.uptime() * 1000) / 1000),
  );
  return o.lines.join("\n") + "\n";
}
