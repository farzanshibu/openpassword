/**
 * The Model Context Protocol, server side, tools only, over newline-delimited JSON-RPC (the stdio transport).
 *
 * Speaks both eras of the specification (https://modelcontextprotocol.io/specification/2026-07-28/basic/versioning):
 *
 *  - modern (2026-07-28): no handshake. Every request names its protocol version and the client's capabilities
 *    in `params._meta`; `server/discover` is mandatory.
 *  - legacy (2025-11-25 and earlier): the client opens with `initialize`.
 *
 * Requests run concurrently; `notifications/cancelled` aborts one. Nothing but protocol messages may reach
 * stdout, so everything else the process prints is redirected to stderr (see serveStdio).
 */

export const MODERN_VERSIONS = ["2026-07-28"];
export const LEGACY_VERSIONS = ["2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"];

const META = "io.modelcontextprotocol/";
const PARSE_ERROR = -32700;
const INVALID_REQUEST = -32600;
const METHOD_NOT_FOUND = -32601;
const INVALID_PARAMS = -32602;
const INTERNAL_ERROR = -32603;
const UNSUPPORTED_VERSION = -32022;
/** how long clients may cache server/discover and tools/list */
const TTL_MS = 60_000;
const MAX_LINE_BYTES = 1024 * 1024;

export type JsonSchema = {
  type: "object" | "string" | "integer" | "boolean" | "array";
  description?: string;
  properties?: Record<string, JsonSchema>;
  required?: string[];
  additionalProperties?: false;
  items?: JsonSchema;
  minItems?: number;
  maxItems?: number;
  maxLength?: number;
  minimum?: number;
  maximum?: number;
};

export interface Tool {
  name: string;
  title: string;
  description: string;
  inputSchema: JsonSchema;
  annotations?: { readOnlyHint?: boolean; destructiveHint?: boolean; idempotentHint?: boolean; openWorldHint?: boolean };
  /** counts against the stricter limit for tools that start programs */
  heavy?: boolean;
  /** returns the result object; throwing makes a tool execution error the model can read */
  run: (args: Record<string, unknown>, o: { signal: AbortSignal }) => Promise<object>;
}

export interface ServerOptions {
  name: string;
  version: string;
  instructions: string;
  tools: Tool[];
  /** turns a thrown error into the text the model sees */
  errorText?: (e: unknown) => string;
  /** tool calls per minute (default 120; 30 for tools marked heavy) */
  rateLimit?: { calls: number; heavy: number };
}

export interface RpcResponse {
  jsonrpc: "2.0";
  id?: string | number;
  result?: Record<string, unknown>;
  error?: { code: number; message: string; data?: unknown };
}

const isObject = (v: unknown): v is Record<string, unknown> => !!v && typeof v === "object" && !Array.isArray(v);
const isId = (v: unknown): v is string | number => typeof v === "string" || (typeof v === "number" && Number.isFinite(v));

class RpcError extends Error {
  code: number;
  data?: unknown;
  constructor(code: number, message: string, data?: unknown) {
    super(message);
    this.code = code;
    this.data = data;
  }
}

/** Checks tool arguments against the (small) subset of JSON Schema the tools use; returns what's wrong. */
export function validate(schema: JsonSchema, value: unknown, at = "arguments"): string | null {
  switch (schema.type) {
    case "object": {
      if (!isObject(value)) return `${at} must be an object`;
      for (const k of schema.required ?? []) if (value[k] === undefined) return `${at}.${k} is required`;
      for (const [k, v] of Object.entries(value)) {
        const prop = schema.properties && Object.prototype.hasOwnProperty.call(schema.properties, k) ? schema.properties[k] : undefined;
        if (!prop) {
          if (schema.additionalProperties === false) return `${at}.${k} isn't a known argument`;
          continue;
        }
        const problem = validate(prop, v, `${at}.${k}`);
        if (problem) return problem;
      }
      return null;
    }
    case "array": {
      if (!Array.isArray(value)) return `${at} must be an array`;
      if (schema.minItems !== undefined && value.length < schema.minItems) return `${at} needs at least ${schema.minItems} item(s)`;
      if (schema.maxItems !== undefined && value.length > schema.maxItems) return `${at} can have at most ${schema.maxItems} items`;
      for (let i = 0; i < value.length; i++) {
        const problem = schema.items ? validate(schema.items, value[i], `${at}[${i}]`) : null;
        if (problem) return problem;
      }
      return null;
    }
    case "string":
      if (typeof value !== "string") return `${at} must be a string`;
      if (schema.maxLength !== undefined && value.length > schema.maxLength) return `${at} is too long`;
      return null;
    case "integer":
      if (!Number.isInteger(value)) return `${at} must be a whole number`;
      if (schema.minimum !== undefined && (value as number) < schema.minimum) return `${at} must be at least ${schema.minimum}`;
      if (schema.maximum !== undefined && (value as number) > schema.maximum) return `${at} must be at most ${schema.maximum}`;
      return null;
    case "boolean":
      return typeof value === "boolean" ? null : `${at} must be true or false`;
  }
}

export class McpServer {
  private o: ServerOptions;
  /** set by `initialize`: requests without per-request metadata are then served the legacy way */
  private legacy: string | null = null;
  private running = new Map<string | number, AbortController>();
  private calls: number[] = [];
  private heavyCalls: number[] = [];

  constructor(o: ServerOptions) {
    this.o = o;
  }

  /** Handles one parsed message; null when nothing is to be sent back. */
  async handle(msg: unknown): Promise<RpcResponse | null> {
    if (!isObject(msg)) return { jsonrpc: "2.0", error: { code: INVALID_REQUEST, message: "Invalid request" } };
    // a response: this server never asks the client anything
    if (msg.method === undefined && ("result" in msg || "error" in msg)) return null;
    const id = msg.id;
    if (msg.jsonrpc !== "2.0" || typeof msg.method !== "string" || (id !== undefined && !isId(id))) {
      return { jsonrpc: "2.0", ...(isId(id) ? { id } : {}), error: { code: INVALID_REQUEST, message: "Invalid request" } };
    }
    const params = isObject(msg.params) ? msg.params : {};
    if (id === undefined) {
      if (msg.method === "notifications/cancelled" && isId(params.requestId)) this.running.get(params.requestId)?.abort();
      return null;
    }
    const abort = new AbortController();
    this.running.set(id, abort);
    try {
      const result = await this.request(msg.method, params, abort.signal);
      // a cancelled request gets no response
      return abort.signal.aborted ? null : { jsonrpc: "2.0", id, result };
    } catch (e) {
      if (abort.signal.aborted) return null;
      if (e instanceof RpcError) return { jsonrpc: "2.0", id, error: { code: e.code, message: e.message, ...(e.data !== undefined ? { data: e.data } : {}) } };
      return { jsonrpc: "2.0", id, error: { code: INTERNAL_ERROR, message: "Internal error" } };
    } finally {
      if (this.running.get(id) === abort) this.running.delete(id);
    }
  }

  /** Stops everything that is still running (the client went away). */
  abortAll() {
    for (const c of this.running.values()) c.abort();
  }

  private async request(method: string, params: Record<string, unknown>, signal: AbortSignal): Promise<Record<string, unknown>> {
    const meta = isObject(params._meta) ? params._meta : {};
    const version = meta[`${META}protocolVersion`];
    const serverInfo = { name: this.o.name, version: this.o.version };

    if (version === undefined) {
      if (method === "initialize") {
        const wanted = params.protocolVersion;
        this.legacy = typeof wanted === "string" && LEGACY_VERSIONS.includes(wanted) ? wanted : LEGACY_VERSIONS[0];
        return { protocolVersion: this.legacy, capabilities: { tools: {} }, serverInfo, instructions: this.o.instructions };
      }
      if (method === "ping") return {};
      if (!this.legacy) {
        throw new RpcError(INVALID_PARAMS, `Missing _meta["${META}protocolVersion"]. Supported protocol versions: ${[...MODERN_VERSIONS, ...LEGACY_VERSIONS].join(", ")}`);
      }
      return this.feature(method, params, signal);
    }

    if (typeof version !== "string" || !MODERN_VERSIONS.includes(version)) {
      throw new RpcError(UNSUPPORTED_VERSION, "Unsupported protocol version", { supported: [...MODERN_VERSIONS, ...LEGACY_VERSIONS], requested: version });
    }
    if (!isObject(meta[`${META}clientCapabilities`])) throw new RpcError(INVALID_PARAMS, `Missing _meta["${META}clientCapabilities"]`);
    const complete = (r: Record<string, unknown>) => ({ resultType: "complete", ...r, _meta: { [`${META}serverInfo`]: serverInfo } });
    if (method === "server/discover") {
      return complete({ supportedVersions: [...MODERN_VERSIONS, ...LEGACY_VERSIONS], capabilities: { tools: {} }, instructions: this.o.instructions, ttlMs: TTL_MS, cacheScope: "private" });
    }
    const r = await this.feature(method, params, signal);
    return complete(method === "tools/list" ? { ...r, ttlMs: TTL_MS, cacheScope: "private" } : r);
  }

  private async feature(method: string, params: Record<string, unknown>, signal: AbortSignal): Promise<Record<string, unknown>> {
    if (method === "tools/list") {
      return { tools: this.o.tools.map(({ name, title, description, inputSchema, annotations }) => ({ name, title, description, inputSchema, ...(annotations ? { annotations } : {}) })) };
    }
    if (method === "tools/call") return this.call(params, signal);
    throw new RpcError(METHOD_NOT_FOUND, `Method not found: ${method}`);
  }

  private limited(list: number[], max: number): boolean {
    const now = Date.now();
    while (list.length && now - list[0] > 60_000) list.shift();
    if (list.length >= max) return true;
    list.push(now);
    return false;
  }

  private async call(params: Record<string, unknown>, signal: AbortSignal): Promise<Record<string, unknown>> {
    const tool = this.o.tools.find((t) => t.name === params.name);
    if (!tool) throw new RpcError(INVALID_PARAMS, `Unknown tool: ${String(params.name)}`);
    const args = params.arguments === undefined ? {} : params.arguments;
    const failed = (text: string) => ({ content: [{ type: "text", text }], isError: true });
    const rate = this.o.rateLimit ?? { calls: 120, heavy: 30 };
    if (this.limited(this.calls, rate.calls) || (tool.heavy && this.limited(this.heavyCalls, rate.heavy))) {
      return failed("Rate limit reached: wait a minute before calling this again.");
    }
    const problem = validate(tool.inputSchema, args);
    if (problem) return failed(`Invalid arguments: ${problem}.`);
    try {
      const out = await tool.run(args as Record<string, unknown>, { signal });
      return { content: [{ type: "text", text: JSON.stringify(out, null, 2) }], structuredContent: out, isError: false };
    } catch (e) {
      return failed(this.o.errorText?.(e) ?? (e instanceof Error ? e.message : String(e)));
    }
  }
}

/** Runs the server on stdin/stdout until the client closes stdin. */
export async function serveStdio(server: McpServer, input: NodeJS.ReadableStream = process.stdin, output: NodeJS.WritableStream = process.stdout): Promise<void> {
  const write = output.write.bind(output);
  const ownStdout = output === process.stdout;
  // only protocol messages may go to stdout
  const restore = process.stdout.write;
  const consoleLog = console.log;
  if (ownStdout) {
    process.stdout.write = process.stderr.write.bind(process.stderr) as typeof process.stdout.write;
    console.log = (...a: unknown[]) => console.error(...a);
  }
  const send = (m: unknown) => void write(JSON.stringify(m) + "\n");
  const pending = new Set<Promise<void>>();
  const dispatch = (line: string) => {
    let msg: unknown;
    try {
      msg = JSON.parse(line);
    } catch {
      return send({ jsonrpc: "2.0", error: { code: PARSE_ERROR, message: "Parse error" } });
    }
    const p: Promise<void> = (async () => {
      // JSON-RPC batches are part of the 2025-03-26 revision
      if (Array.isArray(msg)) {
        const replies = (await Promise.all(msg.map((m) => server.handle(m)))).filter(Boolean);
        if (replies.length) send(replies);
        return;
      }
      const reply = await server.handle(msg);
      if (reply) send(reply);
    })().finally(() => pending.delete(p));
    pending.add(p);
  };
  try {
    let buffer = "";
    let tooLong = false;
    input.setEncoding("utf8");
    for await (const chunk of input as AsyncIterable<string>) {
      buffer += chunk;
      let nl: number;
      while ((nl = buffer.indexOf("\n")) !== -1) {
        const line = buffer.slice(0, nl).trim();
        buffer = buffer.slice(nl + 1);
        if (tooLong) tooLong = false;
        else if (line) dispatch(line);
      }
      if (buffer.length > MAX_LINE_BYTES) {
        buffer = "";
        tooLong = true;
        send({ jsonrpc: "2.0", error: { code: INVALID_REQUEST, message: "Message too long" } });
      }
    }
    // the client went away: give quick calls a moment, then stop the rest
    let timer: NodeJS.Timeout | undefined;
    await Promise.race([Promise.allSettled([...pending]), new Promise((r) => (timer = setTimeout(r, 5000)))]);
    clearTimeout(timer);
    server.abortAll();
    await Promise.allSettled([...pending]);
  } finally {
    if (ownStdout) {
      process.stdout.write = restore;
      console.log = consoleLog;
    }
  }
}
