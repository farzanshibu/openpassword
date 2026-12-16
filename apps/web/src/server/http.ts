import "server-only";
import crypto from "node:crypto";
import { unstable_rethrow } from "next/navigation";
import { connection } from "next/server";
import fs from "node:fs";
import path from "node:path";
import { DEFAULT_POLICIES, type AccountInfo, type Policies, type UserInfo } from "@openpassword/core";
import { DATA_DIR, one, run } from "./db";
import { log, noteRequestUser, requestContext, serializeError, type Level, type RequestContext } from "./log";
import { countSignin, observeRequest } from "./metrics";
import { msg } from "@openpassword/core";

export class HttpError extends Error {
  status: number;
  code: string;
  /** Extra fields for the JSON error body (e.g. storage usage). */
  extra?: Record<string, unknown>;
  /** Extra response headers (e.g. Retry-After). */
  headers?: Record<string, string>;
  constructor(status: number, code: string, message: string, opts: { extra?: Record<string, unknown>; headers?: Record<string, string> } = {}) {
    super(message);
    this.status = status;
    this.code = code;
    this.extra = opts.extra;
    this.headers = opts.headers;
  }
}

export const json = (data: unknown, init: ResponseInit = {}) =>
  new Response(JSON.stringify(data ?? null), {
    ...init,
    headers: { "content-type": "application/json", "cache-control": "no-store", ...(init.headers ?? {}) },
  });

export const noContent = (headers?: HeadersInit) => new Response(null, { status: 204, headers });

type Handler<C> = (req: Request, ctx: C) => Promise<Response> | Response;

const REQUEST_ID = /^[A-Za-z0-9._:-]{8,128}$/;
/** Requests that monitoring makes all the time: logged at debug level when they succeed. */
const QUIET = new Set(["/api/health", "/api/metrics"]);

/** The route pattern (/api/items/[id]) for metrics, from the path and the route's params. */
async function routePattern(pathname: string, ctx: unknown): Promise<string> {
  let params: Record<string, string | string[] | undefined> | undefined;
  try {
    params = await (ctx as { params?: Promise<Record<string, string | string[] | undefined>> } | undefined)?.params;
  } catch {
    /* no params */
  }
  if (!params || typeof params !== "object" || !Object.keys(params).length) return pathname;
  const names = new Map<string, string>();
  for (const [k, v] of Object.entries(params)) for (const s of Array.isArray(v) ? v : v ? [v] : []) names.set(s, k);
  return pathname
    .split("/")
    .map((seg) => {
      let s = seg;
      try {
        s = decodeURIComponent(seg);
      } catch {
        /* keep as is */
      }
      const k = names.get(s);
      return k ? `[${k}]` : seg;
    })
    .join("/");
}

function withHeaders(res: Response, headers: Record<string, string>): Response {
  try {
    for (const [k, v] of Object.entries(headers)) res.headers.set(k, v);
    return res;
  } catch {
    // Immutable headers (e.g. Response.redirect): copy the response.
    const copy = new Response(res.body, res);
    for (const [k, v] of Object.entries(headers)) copy.headers.set(k, v);
    return copy;
  }
}

/**
 * Wraps a route handler with error handling, CSRF protection for cookie-authenticated mutations, a request id
 * (x-request-id, honoured when the proxy sends a sane one), one structured log line per request and metrics.
 * Logged: id, method, path (never the query string), route, status, duration, user id, client IP, error code
 * or stack. Never bodies, headers, tokens or query strings.
 */
export function route<C = unknown>(fn: Handler<C>): Handler<C> {
  return async (req, ctx) => {
    // Every API route answers at request time: never prerender one at build time.
    await connection();
    const started = performance.now();
    const incoming = req.headers.get("x-request-id");
    const store: RequestContext = { requestId: incoming && REQUEST_ID.test(incoming) ? incoming : crypto.randomUUID() };
    let failure: { status: number; code?: string; err?: unknown } | null = null;
    const res = await requestContext.run(store, async () => {
      try {
        // (/scim only accepts bearer tokens, never cookies, and identity providers can't send our header.)
        if (req.method !== "GET" && req.method !== "HEAD" && !req.headers.get("authorization") && !new URL(req.url).pathname.startsWith("/scim/")) {
          // Browsers can't send custom headers cross-site without a CORS preflight we never allow.
          if (req.headers.get("x-opw-client") !== "1") throw new HttpError(403, "csrf", "Missing client header");
        }
        return await fn(req, ctx);
      } catch (e) {
        // Let Next.js handle its own control-flow errors (e.g. bailing out of prerendering at build time).
        unstable_rethrow(e);
        if (e instanceof HttpError) {
          failure = { status: e.status, code: e.code };
          const current = "current" in e ? { current: (e as HttpError & { current: unknown }).current } : {};
          return json({ error: e.message, code: e.code, ...e.extra, ...current }, { status: e.status, headers: e.headers });
        }
        failure = { status: 500, code: "internal", err: e };
        return json({ error: "Something went wrong", code: "internal", requestId: store.requestId }, { status: 500 });
      }
    });
    const seconds = (performance.now() - started) / 1000;
    const pathname = new URL(req.url).pathname;
    const pattern = await routePattern(pathname, ctx);
    observeRequest(pattern, req.method, res.status, seconds);
    const f = failure as { status: number; code?: string; err?: unknown } | null;
    const level: Level = res.status >= 500 ? "error" : res.status === 429 ? "warn" : QUIET.has(pattern) && res.status < 400 ? "debug" : "info";
    log(level, "request", {
      requestId: store.requestId,
      method: req.method,
      path: pathname,
      route: pattern !== pathname ? pattern : undefined,
      status: res.status,
      durationMs: Math.round(seconds * 10_000) / 10,
      userId: store.userId,
      ip: clientIp(req) ?? undefined,
      errorCode: f?.code,
      err: f?.err !== undefined ? serializeError(f.err) : undefined,
    });
    return withHeaders(res, { "x-request-id": store.requestId });
  };
}

export async function body<T>(req: Request, maxBytes = 1_000_000): Promise<T> {
  const text = await req.text();
  if (text.length > maxBytes) throw new HttpError(413, "too_large", msg("Request too large"));
  try {
    return JSON.parse(text) as T;
  } catch {
    throw new HttpError(400, "bad_json", "Invalid JSON");
  }
}

export function need<T>(v: T | null | undefined, field: string): T {
  if (v === undefined || v === null || v === "") throw new HttpError(400, "invalid", `Missing ${field}`);
  return v;
}

export function clientIp(req: Request): string | null {
  return req.headers.get("x-forwarded-for")?.split(",")[0]?.trim() || req.headers.get("x-real-ip") || null;
}

export const newId = () => crypto.randomBytes(16).toString("base64url").toLowerCase().replace(/[^a-z0-9]/g, "").slice(0, 20) + crypto.randomBytes(3).toString("hex");

export const sha256hex = (s: string) => crypto.createHash("sha256").update(s).digest("hex");

let secretCache: Buffer | null = null;
/**
 * Per-installation secret for HMACs (fake salts for unknown emails, rate-limit keys) and for sealing secrets at rest
 * (two-factor secrets, sign-in handshakes). Every server process of an installation must use the same one: it is
 * server.secret in the data directory (shared by the processes, or copied to each), or OPENPASSWORD_SERVER_SECRET
 * (that file's bytes, base64) for processes that share no directory.
 */
export function serverSecret(): Buffer {
  if (secretCache) return secretCache;
  const p = path.join(DATA_DIR, "server.secret");
  const given = process.env.OPENPASSWORD_SERVER_SECRET?.trim();
  if (given) {
    const secret = Buffer.from(given, "base64");
    if (secret.length < 32) throw new Error("OPENPASSWORD_SERVER_SECRET must be at least 32 bytes, base64-encoded (for example `base64 < server.secret`).");
    if (fs.existsSync(p) && !fs.readFileSync(p).equals(secret)) {
      throw new Error(`OPENPASSWORD_SERVER_SECRET isn't the secret in ${p}: two-factor secrets sealed with that one would no longer open. Set it to \`base64 < server.secret\`, or remove one of them.`);
    }
    return (secretCache = secret);
  }
  fs.mkdirSync(DATA_DIR, { recursive: true });
  if (!fs.existsSync(p)) {
    // Several server processes may share the data directory and start together: write the whole file under another
    // name and link it into place, which fails if another process was first (and then its secret is the one).
    const tmp = `${p}.${process.pid}-${crypto.randomBytes(4).toString("hex")}.tmp`;
    fs.writeFileSync(tmp, crypto.randomBytes(32), { mode: 0o600 });
    try {
      fs.linkSync(tmp, p);
    } catch (e) {
      // file systems without hard links: exclusive create instead
      if ((e as NodeJS.ErrnoException).code !== "EEXIST") {
        try {
          fs.writeFileSync(p, fs.readFileSync(tmp), { mode: 0o600, flag: "wx" });
        } catch (e2) {
          if ((e2 as NodeJS.ErrnoException).code !== "EEXIST") throw e2;
        }
      }
    } finally {
      fs.rmSync(tmp, { force: true });
    }
  }
  secretCache = fs.readFileSync(p);
  return secretCache;
}

// ───────────────────────────── row mappers ─────────────────────────────

export interface UserRow {
  id: string;
  account_id: string;
  email: string;
  name: string;
  avatar_color: string;
  role: string;
  state: string;
  kind: string;
  auth_method: string;
  salt: string;
  iterations: number;
  srp_verifier: string | null;
  keyset: string;
  mfa_secret: string | null;
  mfa_pending_secret: string | null;
  mfa_enabled_at: number | null;
  mfa_recovery: string;
  mfa_last_counter: number;
  travel_mode: number;
  recovery_enc_sym_key: string | null;
  recovery_token_hash: string | null;
  recovery_started_at: number | null;
  /** set when the person cancelled an admin-started recovery by signing in (schema v3) */
  recovery_cancelled_at: number | null;
  /** changes when the password, Secret Key or keys are replaced (schema v6); null until first needed */
  credential_stamp?: string | null;
  /** JSON list of earlier stamps (sha256) with what changed (schema v6) */
  credential_history?: string;
  /** service accounts: the token stops working at this time (schema v9); null: never */
  token_expires_at?: number | null;
  /** service accounts: when the token was last rotated (schema v9) */
  token_rotated_at?: number | null;
  created_at: number;
  last_auth_at: number | null;
}

export interface AccountRow {
  id: string;
  name: string;
  type: string;
  domain: string;
  policies: string;
  integrations: string;
  sso: string;
  recovery_public_key: string | null;
  recovery_enc_private_key: string | null;
  created_at: number;
}

export const toUser = (r: UserRow): UserInfo => ({
  id: r.id,
  accountId: r.account_id,
  email: r.email,
  name: r.name,
  avatarColor: r.avatar_color,
  role: r.role as UserInfo["role"],
  state: r.state as UserInfo["state"],
  createdAt: r.created_at,
  lastAuthAt: r.last_auth_at,
  authMethod: r.auth_method === "sso" ? "sso" : "password",
  mfaEnabled: !!r.mfa_enabled_at,
  travelMode: !!r.travel_mode,
});

export const toAccount = (r: AccountRow): AccountInfo => ({
  id: r.id,
  name: r.name,
  type: r.type as AccountInfo["type"],
  domain: r.domain,
  createdAt: r.created_at,
});

export function policiesOf(accountId: string): Policies {
  const r = one<{ policies: string }>("SELECT policies FROM accounts WHERE id = ?", accountId);
  return { ...DEFAULT_POLICIES, ...(r ? JSON.parse(r.policies) : {}) };
}

// ───────────────────────────── activity log ─────────────────────────────

export function logActivity(
  req: Request | null,
  accountId: string,
  userId: string | null,
  action: string,
  target: { type?: string; id?: string } = {},
  details: Record<string, unknown> = {},
) {
  const createdAt = Date.now();
  const id = newId();
  const ip = req ? clientIp(req) : null;
  if (action === "signin") countSignin(String(details.method ?? "password"));
  if (userId && action !== "signin.failed") noteRequestUser(userId);
  run(
    "INSERT INTO activity (id, account_id, user_id, action, target_type, target_id, details, ip, created_at) VALUES (?,?,?,?,?,?,?,?,?)",
    id,
    accountId,
    userId,
    action,
    target.type ?? null,
    target.id ?? null,
    JSON.stringify(details),
    ip,
    createdAt,
  );
  // Fire-and-forget webhook delivery (Integrations → Activity webhook).
  const acc = one<{ integrations: string }>("SELECT integrations FROM accounts WHERE id = ?", accountId);
  const cfg = acc ? (JSON.parse(acc.integrations) as { webhookUrl?: string; webhookEvents?: string[] }) : {};
  if (cfg.webhookUrl && (!cfg.webhookEvents?.length || cfg.webhookEvents.some((e) => action.startsWith(e)))) {
    fetch(cfg.webhookUrl, {
      method: "POST",
      headers: { "content-type": "application/json", "user-agent": "OpenPassword-Webhook/1.0" },
      body: JSON.stringify({ id, action, userId, target, details, ip, createdAt }),
      signal: AbortSignal.timeout(5000),
    }).catch(() => {});
  }
}

// ───────────────────────────── server-side secrets at rest ─────────────────────────────

/** Encrypts values the server itself must read later (TOTP secrets, the SSO client secret). */
export function sealSecret(plain: string): string {
  const key = crypto.createHash("sha256").update(serverSecret()).update("seal").digest();
  const iv = crypto.randomBytes(12);
  const c = crypto.createCipheriv("aes-256-gcm", key, iv);
  const ct = Buffer.concat([c.update(plain, "utf8"), c.final()]);
  return Buffer.concat([iv, c.getAuthTag(), ct]).toString("base64");
}

export function openSecret(sealed: string): string {
  const key = crypto.createHash("sha256").update(serverSecret()).update("seal").digest();
  const buf = Buffer.from(sealed, "base64");
  const d = crypto.createDecipheriv("aes-256-gcm", key, buf.subarray(0, 12));
  d.setAuthTag(buf.subarray(12, 28));
  return Buffer.concat([d.update(buf.subarray(28)), d.final()]).toString("utf8");
}

/** Public URL of this server, for links in emails. Set PUBLIC_URL behind a proxy. */
export function appUrl(req: Request): string {
  if (process.env.PUBLIC_URL) return process.env.PUBLIC_URL.replace(/\/$/, "");
  const u = new URL(req.url);
  const proto = req.headers.get("x-forwarded-proto") ?? u.protocol.replace(":", "");
  const host = req.headers.get("x-forwarded-host") ?? req.headers.get("host") ?? u.host;
  return `${proto}://${host}`;
}

export const userById = (id: string) => one<UserRow>("SELECT * FROM users WHERE id = ?", id);
export const accountById = (id: string) => one<AccountRow>("SELECT * FROM accounts WHERE id = ?", id);
