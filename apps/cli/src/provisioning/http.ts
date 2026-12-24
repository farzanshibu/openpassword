/** Requests to Google and to the SCIM endpoint: time limits, retries, no redirects. Errors never include headers or bodies sent. */
import { CliError, EXIT } from "../errors.ts";

export class HttpFailure extends CliError {
  readonly status: number;
  readonly body: unknown;
  constructor(message: string, status: number, body: unknown = null, hint?: string) {
    super(message, { exit: status === 0 ? EXIT.OFFLINE : status === 401 ? EXIT.AUTH : EXIT.ERROR, code: status === 0 ? "offline" : `http_${status}`, hint });
    this.status = status;
    this.body = body;
  }
}

export interface RequestOptions {
  method?: string;
  headers?: Record<string, string>;
  body?: string;
  /** sending it twice does no harm: also try again after a server error or a lost connection */
  repeatable?: boolean;
  /** an answer that asks to slow down, besides 429 and 503 */
  slowDown?: (status: number, body: unknown) => boolean;
}

const TIMEOUT_MS = 30_000;
const ATTEMPTS = 5;
/** first wait between attempts; doubles each time */
export const backoff = { ms: 1000 };
const MAX_WAIT_MS = 60_000;
const sleep = (ms: number) => new Promise<void>((r) => setTimeout(r, ms));

/** The answer's status and JSON (null when it isn't JSON). `who` names the other side in errors. */
export async function requestJson(who: string, url: string, o: RequestOptions = {}): Promise<{ status: number; body: unknown }> {
  for (let attempt = 1; ; attempt++) {
    let res: Response;
    let text: string;
    try {
      // a redirect would send the token somewhere else
      res = await fetch(url, { method: o.method ?? "GET", headers: o.headers, body: o.body, redirect: "manual", signal: AbortSignal.timeout(TIMEOUT_MS) });
      text = await res.text();
    } catch (e) {
      if (o.repeatable && attempt < ATTEMPTS) {
        await sleep(Math.min(backoff.ms * 2 ** (attempt - 1), MAX_WAIT_MS));
        continue;
      }
      const cause = (e as { cause?: { code?: string } }).cause?.code ?? ((e as Error).name === "TimeoutError" ? "no answer in time" : "connection failed");
      throw new HttpFailure(`Can't reach ${who} (${cause}).`, 0);
    }
    if (res.status >= 300 && res.status < 400) throw new HttpFailure(`${who} answered with a redirect, which isn't followed.`, res.status, null, "Use the final address (https://, without a path that redirects).");
    let body: unknown = null;
    try {
      body = text ? JSON.parse(text) : null;
    } catch {
      /* not JSON: a proxy's error page, say */
    }
    const busy = res.status === 429 || res.status === 503 || !!o.slowDown?.(res.status, body);
    if ((busy || (o.repeatable && res.status >= 500)) && attempt < ATTEMPTS) {
      const asked = Number(res.headers.get("retry-after"));
      await sleep(Math.min(asked > 0 ? asked * 1000 : backoff.ms * 2 ** (attempt - 1), MAX_WAIT_MS));
      continue;
    }
    return { status: res.status, body };
  }
}
