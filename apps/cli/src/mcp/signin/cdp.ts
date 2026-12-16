/**
 * A small Chrome DevTools Protocol client over the WebSocket built into Node.js 22 (no dependency). It talks to the
 * endpoint the person starting the server configured, never to one an agent names: whatever answers there receives
 * the values that are filled.
 *
 * It can also talk to a browser this process started with --remote-debugging-pipe (Cdp.overPipe): then no port is
 * open, and nothing else on the machine can attach to that browser.
 */
import type { Readable, Writable } from "node:stream";

/** A failure whose message is safe to show the agent (it never contains a value that was sent). */
export class CdpError extends Error {}

type Pending = { resolve: (v: unknown) => void; reject: (e: Error) => void; timer: NodeJS.Timeout; method: string };

/** Where messages go and come from: a WebSocket, or the browser's own pipes. */
interface Transport {
  send(text: string): void;
  close(): void;
}

/** --remote-debugging-pipe: the browser reads commands from its fd 3 and writes to its fd 4, each message ended by NUL. */
function pipeTransport(write: Writable, read: Readable, receive: (data: string) => void, closed: (e: Error) => void): Transport {
  let buffer = "";
  read.setEncoding("utf8");
  read.on("data", (chunk: string) => {
    buffer += chunk;
    let end: number;
    while ((end = buffer.indexOf("\0")) !== -1) {
      const msg = buffer.slice(0, end);
      buffer = buffer.slice(end + 1);
      receive(msg);
    }
  });
  read.on("close", () => closed(new CdpError("The browser closed the DevTools connection.")));
  read.on("error", () => closed(new CdpError("The DevTools connection failed.")));
  write.on("error", () => closed(new CdpError("The DevTools connection failed.")));
  return {
    send: (text) => void write.write(text + "\0"),
    close: () => {
      write.end();
      read.destroy();
    },
  };
}

const COMMAND_TIMEOUT_MS = 15_000;
const CONNECT_TIMEOUT_MS = 5_000;

/** The browser-wide WebSocket of an endpoint given as http(s):// (asks /json/version) or ws(s):// (as is). */
export async function browserSocketUrl(endpoint: URL, signal: AbortSignal): Promise<string> {
  if (endpoint.protocol === "ws:" || endpoint.protocol === "wss:") return endpoint.href;
  const base = endpoint.href.endsWith("/") ? endpoint.href : endpoint.href + "/";
  let info: { webSocketDebuggerUrl?: unknown };
  try {
    const res = await fetch(new URL("json/version", base), { signal: AbortSignal.any([signal, AbortSignal.timeout(CONNECT_TIMEOUT_MS)]), redirect: "error" });
    if (!res.ok) throw new Error(String(res.status));
    info = (await res.json()) as typeof info;
  } catch {
    if (signal.aborted) throw new CdpError("Cancelled.");
    throw new CdpError(`No browser answers at ${endpoint.origin}: start Chrome or Chromium with --remote-debugging-port and a dedicated --user-data-dir.`);
  }
  let ws: URL;
  try {
    ws = new URL(String(info.webSocketDebuggerUrl));
  } catch {
    throw new CdpError(`${endpoint.origin} doesn't look like a browser's DevTools endpoint.`);
  }
  // stay on the configured host: only the path comes from the answer
  return `${endpoint.protocol === "https:" ? "wss:" : "ws:"}//${endpoint.host}${ws.pathname}`;
}

export class Cdp {
  private transport: Transport;
  private next = 1;
  private waiting = new Map<number, Pending>();
  private closed = false;

  private constructor(make: (receive: (data: unknown) => void, closed: (e: Error) => void) => Transport) {
    this.transport = make(
      (data) => this.receive(data),
      (e) => this.fail(e),
    );
  }

  private static overWebSocket(ws: WebSocket): Cdp {
    return new Cdp((receive, closed) => {
      ws.addEventListener("message", (e) => receive(e.data));
      ws.addEventListener("close", () => closed(new CdpError("The browser closed the DevTools connection.")));
      ws.addEventListener("error", () => closed(new CdpError("The DevTools connection failed.")));
      return { send: (text) => ws.send(text), close: () => ws.close() };
    });
  }

  /** A browser started by this process with --remote-debugging-pipe: `write` is its fd 3, `read` its fd 4. */
  static overPipe(write: Writable, read: Readable): Cdp {
    return new Cdp((receive, closed) => pipeTransport(write, read, receive, closed));
  }

  static async connect(endpoint: URL, signal: AbortSignal): Promise<Cdp> {
    if (typeof WebSocket === "undefined") throw new CdpError("Signing in to websites needs Node.js 22 or newer (WebSocket).");
    const url = await browserSocketUrl(endpoint, signal);
    const ws = new WebSocket(url);
    await new Promise<void>((resolve, reject) => {
      const timer = setTimeout(() => done(new CdpError(`The browser at ${endpoint.origin} didn't accept a DevTools connection.`)), CONNECT_TIMEOUT_MS);
      const done = (e?: Error) => {
        clearTimeout(timer);
        signal.removeEventListener("abort", onAbort);
        if (!e) return resolve();
        try {
          ws.close();
        } catch {
          /* not open */
        }
        reject(e);
      };
      const onAbort = () => done(new CdpError("Cancelled."));
      signal.addEventListener("abort", onAbort, { once: true });
      ws.addEventListener("open", () => done(), { once: true });
      ws.addEventListener("error", () => done(new CdpError(`The browser at ${endpoint.origin} didn't accept a DevTools connection.`)), { once: true });
    });
    const cdp = Cdp.overWebSocket(ws);
    signal.addEventListener("abort", () => cdp.close(), { once: true });
    return cdp;
  }

  /** Sends a command (to a page when `sessionId` is given). Errors name the command, never its parameters. */
  send<T = Record<string, unknown>>(method: string, params: Record<string, unknown> = {}, sessionId?: string, timeoutMs = COMMAND_TIMEOUT_MS): Promise<T> {
    if (this.closed) return Promise.reject(new CdpError("The DevTools connection is closed."));
    const id = this.next++;
    return new Promise<T>((resolve, reject) => {
      const timer = setTimeout(() => {
        this.waiting.delete(id);
        reject(new CdpError(`The browser didn't answer (${method}).`));
      }, timeoutMs);
      this.waiting.set(id, { resolve: resolve as (v: unknown) => void, reject, timer, method });
      this.transport.send(JSON.stringify({ id, method, params, ...(sessionId ? { sessionId } : {}) }));
    });
  }

  get isClosed() {
    return this.closed;
  }

  close() {
    if (this.closed) return;
    this.fail(new CdpError("The DevTools connection is closed."));
    try {
      this.transport.close();
    } catch {
      /* already closed */
    }
  }

  private receive(data: unknown) {
    let msg: { id?: number; result?: unknown; error?: { message?: string } };
    try {
      msg = JSON.parse(String(data));
    } catch {
      return;
    }
    if (typeof msg.id !== "number") return; // events: not used
    const p = this.waiting.get(msg.id);
    if (!p) return;
    this.waiting.delete(msg.id);
    clearTimeout(p.timer);
    if (msg.error) p.reject(new CdpError(`${p.method}: ${String(msg.error.message ?? "failed").slice(0, 200)}`));
    else p.resolve(msg.result ?? {});
  }

  private fail(e: Error) {
    this.closed = true;
    for (const p of this.waiting.values()) {
      clearTimeout(p.timer);
      p.reject(e);
    }
    this.waiting.clear();
  }
}
