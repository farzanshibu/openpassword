import "server-only";
import { AsyncLocalStorage } from "node:async_hooks";

/**
 * Structured server logs.
 *
 *   LOG_FORMAT  json (default in production): one JSON object per line on stdout/stderr
 *               pretty (default otherwise): one short human-readable line
 *   LOG_LEVEL   debug | info (default) | warn | error
 *
 * Never pass secrets, tokens, codes, request bodies or query strings as fields. As a safety net, fields whose
 * names look secret are replaced with "[redacted]".
 */

export type Level = "debug" | "info" | "warn" | "error";
const RANK: Record<Level, number> = { debug: 10, info: 20, warn: 30, error: 40 };

const envLevel = (process.env.LOG_LEVEL ?? "").toLowerCase() as Level;
const MIN = RANK[envLevel] ?? RANK.info;
const envFormat = (process.env.LOG_FORMAT ?? "").toLowerCase();
const FORMAT: "json" | "pretty" = envFormat === "json" || envFormat === "pretty" ? envFormat : process.env.NODE_ENV === "production" ? "json" : "pretty";

const SECRET_FIELD = /pass(word|phrase)?|secret|token|authorization|cookie|verifier|proof|^code$|otp|^key$|private/i;

export interface RequestContext {
  requestId: string;
  userId?: string;
}

const g = globalThis as unknown as { __opwLogCtx?: AsyncLocalStorage<RequestContext> };
/** The request being handled (set by the route() wrapper). */
export const requestContext = (g.__opwLogCtx ??= new AsyncLocalStorage<RequestContext>());

/** Records who made the current request, for the request log line. */
export function noteRequestUser(userId: string) {
  const c = requestContext.getStore();
  if (c && !c.userId) c.userId = userId;
}

export function serializeError(e: unknown): Record<string, unknown> {
  if (e instanceof Error) {
    const out: Record<string, unknown> = { name: e.name, message: e.message, stack: e.stack };
    const code = (e as { code?: unknown }).code;
    if (code !== undefined) out.code = code;
    if (e.cause !== undefined) out.cause = serializeError(e.cause);
    return out;
  }
  return { message: String(e) };
}

function clean(fields: Record<string, unknown>): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(fields)) {
    if (v === undefined) continue;
    if (SECRET_FIELD.test(k)) out[k] = "[redacted]";
    else if (v instanceof Error) out[k] = serializeError(v);
    else out[k] = v;
  }
  return out;
}

const COLORS: Record<Level, string> = { debug: "\x1b[90m", info: "\x1b[36m", warn: "\x1b[33m", error: "\x1b[31m" };

function pretty(level: Level, msg: string, f: Record<string, unknown>): string {
  const t = new Date().toISOString().slice(11, 23);
  const tty = process.stdout.isTTY;
  const lvl = (tty ? COLORS[level] : "") + level.toUpperCase().padEnd(5) + (tty ? "\x1b[0m" : "");
  const { err, ...rest } = f;
  const extras = Object.entries(rest)
    .map(([k, v]) => `${k}=${typeof v === "string" ? v : JSON.stringify(v)}`)
    .join(" ");
  let line = `${t} ${lvl} ${msg}${extras ? " " + extras : ""}`;
  if (err && typeof err === "object") {
    const e = err as { stack?: string; message?: string };
    line += "\n" + (e.stack ?? e.message ?? String(err));
  }
  return line;
}

export function log(level: Level, msg: string, fields: Record<string, unknown> = {}) {
  if (RANK[level] < MIN) return;
  const f = clean(fields);
  const line =
    FORMAT === "json"
      ? JSON.stringify({ time: new Date().toISOString(), level, msg, ...f }, (_k, v) => (typeof v === "bigint" ? v.toString() : v))
      : pretty(level, msg, f);
  (level === "error" || level === "warn" ? process.stderr : process.stdout).write(line + "\n");
}

export const logger = {
  debug: (msg: string, fields?: Record<string, unknown>) => log("debug", msg, fields),
  info: (msg: string, fields?: Record<string, unknown>) => log("info", msg, fields),
  warn: (msg: string, fields?: Record<string, unknown>) => log("warn", msg, fields),
  error: (msg: string, fields?: Record<string, unknown>) => log("error", msg, fields),
};
