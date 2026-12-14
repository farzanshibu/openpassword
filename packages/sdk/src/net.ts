/** API clients with timeouts, the "server can't be reached" test, and API errors as OpenPasswordErrors. */
import { ApiClient, ApiError } from "@openpassword/core";
import { OpenPasswordError } from "./errors.ts";

/** fetch() itself failed: no network, DNS, connection refused or reset */
export class NetworkError extends Error {}

export interface FetchOptions {
  /** how long to wait for response headers (default 15 s, or OPENPASSWORD_TIMEOUT_MS) */
  headersTimeoutMs?: number;
  /** whole response (default 5 min: attachments can be 50 MB) */
  totalTimeoutMs?: number;
  userAgent?: string;
  fetch?: typeof fetch;
}

const envTimeout = () => (typeof process !== "undefined" ? Number(process.env.OPENPASSWORD_TIMEOUT_MS) || 0 : 0);

export function timedFetch(o: FetchOptions = {}): typeof fetch {
  const base = o.fetch ?? ((...a: Parameters<typeof fetch>) => fetch(...a));
  return async (input, init) => {
    const ctl = new AbortController();
    const timeout = (ms: number) => setTimeout(() => ctl.abort(new DOMException("The server didn't respond in time.", "TimeoutError")), ms);
    const total = timeout(o.totalTimeoutMs ?? 300_000);
    const headers = timeout(o.headersTimeoutMs ?? (envTimeout() || 15_000));
    try {
      const h = new Headers(init?.headers);
      if (o.userAgent) h.set("user-agent", o.userAgent);
      return await base(input, { ...init, headers: h, signal: ctl.signal });
    } catch (e) {
      if (e instanceof DOMException) throw e;
      if ((e as Error)?.name === "TimeoutError" || (e as Error)?.name === "AbortError") throw e;
      throw new NetworkError(e instanceof Error ? e.message : String(e));
    } finally {
      clearTimeout(headers);
      // `total` keeps running while the body streams; it doesn't hold the process open
      (total as { unref?: () => void }).unref?.();
    }
  };
}

export const newApi = (baseUrl: string, token: string | null = null, o: FetchOptions = {}) => new ApiClient({ baseUrl, token, fetch: timedFetch(o) });

/** The server can't be reached: network failure, timeout, or a reverse proxy whose backend is down. */
export function unreachable(e: unknown): boolean {
  if (e instanceof NetworkError) return true;
  const name = (e as Error)?.name;
  if (name === "TimeoutError" || name === "AbortError") return true;
  if (e instanceof TypeError && /fetch|network|socket|connect/i.test(e.message)) return true;
  return e instanceof ApiError && (e.status === 502 || e.status === 503 || e.status === 504);
}

/** An API or network error as a OpenPasswordError (never includes secrets). */
export function toOpenPasswordError(e: unknown, server: string): OpenPasswordError {
  if (e instanceof OpenPasswordError) return e;
  if (unreachable(e)) {
    const detail = e instanceof ApiError ? ` (${e.status} ${e.message})` : "";
    return new OpenPasswordError("offline", `Can't reach the server at ${server}${detail}.`, { hint: "Check the address and your connection, then try again.", cause: e });
  }
  if (e instanceof ApiError) {
    const o = { status: e.status, serverCode: e.code };
    if (e.status === 401) return new OpenPasswordError("auth", e.message || "Sign in required", o);
    if (e.status === 403) return new OpenPasswordError("forbidden", e.message || "Not allowed", o);
    if (e.status === 404) return new OpenPasswordError("not_found", e.message || "Not found", o);
    if (e.status === 409 || e.status === 410) return new OpenPasswordError("conflict", e.message || "Conflict", o);
    if (e.status === 400 || e.status === 413 || e.status === 422) return new OpenPasswordError("invalid", e.message || "Invalid request", o);
    return new OpenPasswordError("error", e.message || `Server error (${e.status})`, o);
  }
  return new OpenPasswordError("error", e instanceof Error ? e.message : String(e), { cause: e });
}
