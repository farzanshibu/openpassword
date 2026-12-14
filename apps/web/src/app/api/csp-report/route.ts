import { connection } from "next/server";
import { clientIp } from "@/server/http";
import { log } from "@/server/log";

/**
 * Content-Security-Policy violation reports (the policy's report-uri, see src/lib/csp.ts), written to
 * the server log as `csp.violation` so a blocked script or style shows up there instead of only in someone's
 * browser console.
 *
 * Anyone can post here, so: small bodies only, rate limited per client address and overall, and only a few
 * fields are kept, reduced to what can't carry secrets or personal data — the page's path (share ids redacted,
 * never a query string or fragment), the blocked resource's origin or kind, the directive and a source position.
 * Not wrapped in route(): browsers send reports without the app's CSRF header, and nothing here changes state.
 */

const MAX_BODY = 16_384;
const WINDOW_MS = 60_000;
const PER_CLIENT = 20;
const OVERALL = 300;

const g = globalThis as unknown as { __opwCspReports?: { windowStart: number; total: number; byClient: Map<string, number> } };
const rate = (g.__opwCspReports ??= { windowStart: 0, total: 0, byClient: new Map() });

function allowed(client: string): boolean {
  const now = Date.now();
  if (now - rate.windowStart > WINDOW_MS) {
    rate.windowStart = now;
    rate.total = 0;
    rate.byClient.clear();
  }
  const n = (rate.byClient.get(client) ?? 0) + 1;
  if (rate.byClient.size < 10_000) rate.byClient.set(client, n);
  rate.total++;
  return n <= PER_CLIENT && rate.total <= OVERALL;
}

const str = (v: unknown, max = 100) => (typeof v === "string" ? v.slice(0, max) : undefined);
const num = (v: unknown) => (typeof v === "number" && Number.isFinite(v) ? Math.trunc(v) : undefined);

/** Path of a same-site URL, without query or fragment; share ids (/share/{id}) redacted. */
function pathOf(u: unknown): string | undefined {
  if (typeof u !== "string" || !u) return undefined;
  try {
    const p = new URL(u, "http://x").pathname.slice(0, 200);
    return p.replace(/^\/share\/[^/]+/, "/share/[id]").replace(/^\/api\/shares\/[^/]+/, "/api/shares/[id]");
  } catch {
    return undefined;
  }
}

/** The blocked resource: a keyword (inline, eval, data, blob…) or an origin — never a full URL. */
function blockedOf(u: unknown): string | undefined {
  if (typeof u !== "string" || !u) return undefined;
  if (/^[a-z-]+$/i.test(u)) return u.slice(0, 40);
  try {
    const url = new URL(u);
    return url.protocol === "http:" || url.protocol === "https:" || url.protocol === "ws:" || url.protocol === "wss:" ? url.origin : url.protocol;
  } catch {
    return "unknown";
  }
}

interface Violation {
  documentURL?: unknown;
  blockedURL?: unknown;
  effectiveDirective?: unknown;
  violatedDirective?: unknown;
  disposition?: unknown;
  sourceFile?: unknown;
  lineNumber?: unknown;
  columnNumber?: unknown;
  statusCode?: unknown;
}

/** Report API (application/reports+json) and report-uri (application/csp-report) bodies, in one shape. */
function violations(body: unknown): Violation[] {
  if (Array.isArray(body)) {
    return body
      .filter((r) => r && typeof r === "object" && (r as { type?: unknown }).type === "csp-violation")
      .map((r) => ((r as { body?: unknown }).body ?? {}) as Violation)
      .slice(0, 10);
  }
  const r = (body as { "csp-report"?: Record<string, unknown> } | null)?.["csp-report"];
  if (!r || typeof r !== "object") return [];
  return [
    {
      documentURL: r["document-uri"],
      blockedURL: r["blocked-uri"],
      effectiveDirective: r["effective-directive"],
      violatedDirective: r["violated-directive"],
      disposition: r["disposition"],
      sourceFile: r["source-file"],
      lineNumber: r["line-number"],
      columnNumber: r["column-number"],
      statusCode: r["status-code"],
    },
  ];
}

const accepted = () => new Response(null, { status: 204, headers: { "cache-control": "no-store" } });

export async function POST(req: Request) {
  await connection();
  const type = (req.headers.get("content-type") ?? "").split(";")[0].trim().toLowerCase();
  if (type !== "application/csp-report" && type !== "application/reports+json" && type !== "application/json") return new Response(null, { status: 415 });
  if (Number(req.headers.get("content-length") ?? 0) > MAX_BODY) return new Response(null, { status: 413 });
  // A browser doesn't retry a report it couldn't deliver, so a refused one is simply dropped.
  if (!allowed(clientIp(req) ?? "unknown")) return new Response(null, { status: 429, headers: { "retry-after": "60" } });
  let text: string;
  try {
    text = await req.text();
  } catch {
    return accepted();
  }
  if (text.length > MAX_BODY) return new Response(null, { status: 413 });
  let body: unknown;
  try {
    body = JSON.parse(text);
  } catch {
    return new Response(null, { status: 400 });
  }
  for (const v of violations(body)) {
    log("warn", "csp.violation", {
      page: pathOf(v.documentURL),
      directive: str(v.effectiveDirective ?? v.violatedDirective, 60),
      blocked: blockedOf(v.blockedURL),
      disposition: str(v.disposition, 20),
      source: pathOf(v.sourceFile),
      line: num(v.lineNumber),
      column: num(v.columnNumber),
      status: num(v.statusCode),
    });
  }
  return accepted();
}
