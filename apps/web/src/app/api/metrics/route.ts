import crypto from "node:crypto";
import { HttpError, route } from "@/server/http";
import { renderMetrics } from "@/server/metrics";

const digest = (s: string) => crypto.createHash("sha256").update(s).digest();

/**
 * Prometheus metrics (text exposition format). Off unless METRICS_TOKEN is set; then scrapers must send
 * `Authorization: Bearer <METRICS_TOKEN>`. Contains no personal data: counts, sizes, latencies.
 */
export const GET = route(async (req) => {
  const token = process.env.METRICS_TOKEN;
  if (!token) throw new HttpError(404, "not_found", "Metrics are turned off. Set METRICS_TOKEN to turn them on.");
  const auth = req.headers.get("authorization") ?? "";
  const given = auth.startsWith("Bearer ") ? auth.slice(7).trim() : "";
  if (!given || !crypto.timingSafeEqual(digest(given), digest(token))) {
    throw new HttpError(401, "unauthorized", "Send the metrics token as a bearer token", { headers: { "www-authenticate": 'Bearer realm="metrics"' } });
  }
  return new Response(renderMetrics(), {
    headers: { "content-type": "text/plain; version=0.0.4; charset=utf-8", "cache-control": "no-store" },
  });
});
