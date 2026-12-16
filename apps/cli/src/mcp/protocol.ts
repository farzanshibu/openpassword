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
 *
 * A tool can ask the human a question (form elicitation) when the client supports it: a legacy client gets an
 * `elicitation/create` request and answers it; a modern client gets an `input_required` result and calls the tool
 * again with the answer (multi round-trip requests), which is only accepted with the `requestState` handed out
 * for that exact call.
 */
import { createHash, randomBytes } from "node:crypto";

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

/** A question for the human: a message and a flat form (strings, numbers, booleans). Never for secrets. */
export interface ElicitRequest {
  message: string;
  requestedSchema: { type: "object"; properties: Record<string, Record<string, unknown>>; required?: string[] };
}

export interface ElicitResult {
  action: "accept" | "decline" | "cancel";
  content?: Record<string, unknown>;
}

/**
 * Asks the human through the client. `key` names the question within the tool call. With a modern client the
 * call ends here (the client asks and calls the tool again), so ask before doing anything.
 */
export type Elicit = (key: string, request: ElicitRequest) => Promise<ElicitResult>;

export interface ToolContext {
  signal: AbortSignal;
  /** null when the client can't ask the human */
  elicit: Elicit | null;
}

export interface Tool {
  name: string;
  title: string;
  description: string;
  inputSchema: JsonSchema;
  annotations?: { readOnlyHint?: boolean; destructiveHint?: boolean; idempotentHint?: boolean; openWorldHint?: boolean };
  /** counts against the stricter limit for tools that start programs */
  heavy?: boolean;
  /** returns the result object; throwing makes a tool execution error the model can read */
  run: (args: Record<string, unknown>, o: ToolContext) => Promise<object>;
  /** when the server stops: release what the tool started (a browser) */
  close?: () => Promise<void>;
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

/** how long a human has to answer a question, and a modern client to come back with the answer */
const ELICIT_TIMEOUT_MS = 10 * 60_000;
const MAX_REQUEST_STATES = 64;

/** Does the client say it can show a form? (`elicitation: {}` means form, for backwards compatibility.) */
export function canElicitForm(caps: unknown): boolean {
  if (!isObject(caps) || !isObject(caps.elicitation)) return false;
  return Object.keys(caps.elicitation).length === 0 || isObject(caps.elicitation.form);
}

function elicitResult(v: unknown): ElicitResult | null {
  if (!isObject(v) || !["accept", "decline", "cancel"].includes(v.action as string)) return null;
  return { action: v.action as ElicitResult["action"], ...(isObject(v.content) ? { content: v.content } : {}) };
}

/** A canonical digest of tool arguments, so an answer is only used for the very call it was asked for. */
function digest(v: unknown): string {
  const canon = (x: unknown): unknown =>
    Array.isArray(x) ? x.map(canon) : isObject(x) ? Object.fromEntries(Object.keys(x).sort().map((k) => [k, canon(x[k])])) : x;
  return createHash("sha256").update(JSON.stringify(canon(v)) ?? "").digest("base64url");
}

/** Thrown by a modern client's elicit(): the call ends with an input_required result. */
class InputRequired {
  key: string;
  request: ElicitRequest;
  constructor(key: string, request: ElicitRequest) {
    this.key = key;
    this.request = request;
  }
}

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
  /** what a legacy client said it can do, in `initialize` */
  private legacyCapabilities: unknown = {};
  private running = new Map<string | number, AbortController>();
  private calls: number[] = [];
  private heavyCalls: number[] = [];
  /** sends a message to the client (legacy questions); set by serveStdio */
  private out: ((m: unknown) => void) | null = null;
  private nextId = 1;
  /** questions sent to a legacy client, by request id */
  private asked = new Map<string, (r: unknown) => void>();
  /** requestState values handed to a modern client: which call they belong to, until when (one use each) */
  private states = new Map<string, { tool: string; digest: string; expires: number }>();

  constructor(o: ServerOptions) {
    this.o = o;
  }

  /** Lets the server send requests of its own (questions for the human) to a legacy client. */
  attach(send: ((m: unknown) => void) | null) {
    this.out = send;
  }

  /** Handles one parsed message; null when nothing is to be sent back. */
  async handle(msg: unknown): Promise<RpcResponse | null> {
    if (!isObject(msg)) return { jsonrpc: "2.0", error: { code: INVALID_REQUEST, message: "Invalid request" } };
    // a response: the answer to a question this server asked, or nothing it is waiting for
    if (msg.method === undefined && ("result" in msg || "error" in msg)) {
      if (typeof msg.id === "string") this.asked.get(msg.id)?.("result" in msg ? msg.result : null);
      return null;
    }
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
        this.legacyCapabilities = params.capabilities ?? {};
        return { protocolVersion: this.legacy, capabilities: { tools: {} }, serverInfo, instructions: this.o.instructions };
      }
      if (method === "ping") return {};
      if (!this.legacy) {
        throw new RpcError(INVALID_PARAMS, `Missing _meta["${META}protocolVersion"]. Supported protocol versions: ${[...MODERN_VERSIONS, ...LEGACY_VERSIONS].join(", ")}`);
      }
      return this.feature(method, params, signal, null);
    }

    if (typeof version !== "string" || !MODERN_VERSIONS.includes(version)) {
      throw new RpcError(UNSUPPORTED_VERSION, "Unsupported protocol version", { supported: [...MODERN_VERSIONS, ...LEGACY_VERSIONS], requested: version });
    }
    if (!isObject(meta[`${META}clientCapabilities`])) throw new RpcError(INVALID_PARAMS, `Missing _meta["${META}clientCapabilities"]`);
    const complete = (r: Record<string, unknown>) => ({ resultType: "complete", ...r, _meta: { [`${META}serverInfo`]: serverInfo } });
    if (method === "server/discover") {
      return complete({ supportedVersions: [...MODERN_VERSIONS, ...LEGACY_VERSIONS], capabilities: { tools: {} }, instructions: this.o.instructions, ttlMs: TTL_MS, cacheScope: "private" });
    }
    const r = await this.feature(method, params, signal, { capabilities: meta[`${META}clientCapabilities`] });
    return complete(method === "tools/list" ? { ...r, ttlMs: TTL_MS, cacheScope: "private" } : r);
  }

  /** `modern`: the per-request capabilities of a modern client; null for a legacy one */
  private async feature(method: string, params: Record<string, unknown>, signal: AbortSignal, modern: { capabilities: unknown } | null): Promise<Record<string, unknown>> {
    if (method === "tools/list") {
      return { tools: this.o.tools.map(({ name, title, description, inputSchema, annotations }) => ({ name, title, description, inputSchema, ...(annotations ? { annotations } : {}) })) };
    }
    if (method === "tools/call") return this.call(params, signal, modern);
    throw new RpcError(METHOD_NOT_FOUND, `Method not found: ${method}`);
  }

  /** Asks a legacy client's human; a missing or broken answer counts as "cancel". */
  private ask(request: ElicitRequest, signal: AbortSignal): Promise<ElicitResult> {
    const out = this.out!;
    return new Promise((resolve, reject) => {
      if (signal.aborted) return reject(new Error("Cancelled."));
      const id = `opw-${this.nextId++}`;
      const done = (r: ElicitResult | null, e?: Error) => {
        clearTimeout(timer);
        signal.removeEventListener("abort", onAbort);
        this.asked.delete(id);
        if (e) reject(e);
        else resolve(r ?? { action: "cancel" });
      };
      const onAbort = () => done(null, new Error("Cancelled."));
      const timer = setTimeout(() => done(null), ELICIT_TIMEOUT_MS);
      signal.addEventListener("abort", onAbort, { once: true });
      this.asked.set(id, (r) => done(elicitResult(r)));
      // `mode` arrived with 2025-11-25; older clients know only forms
      out({ jsonrpc: "2.0", id, method: "elicitation/create", params: { ...(this.legacy === "2025-11-25" ? { mode: "form" } : {}), ...request } });
    });
  }

  /**
   * A modern client's answers, when it came back with a requestState this server handed out for this tool and
   * these arguments, in time. Each state works once; anything else means asking again.
   */
  private answers(params: Record<string, unknown>, tool: string, args: unknown): Record<string, unknown> | null {
    const now = Date.now();
    for (const [k, s] of this.states) if (s.expires < now) this.states.delete(k);
    const key = params.requestState;
    const s = typeof key === "string" ? this.states.get(key) : undefined;
    if (!s) return null;
    this.states.delete(key as string);
    if (s.tool !== tool || s.digest !== digest(args)) return null;
    return isObject(params.inputResponses) ? params.inputResponses : null;
  }

  private inputRequired(q: InputRequired, tool: string, args: unknown): Record<string, unknown> {
    const requestState = randomBytes(24).toString("base64url");
    this.states.set(requestState, { tool, digest: digest(args), expires: Date.now() + ELICIT_TIMEOUT_MS });
    while (this.states.size > MAX_REQUEST_STATES) this.states.delete(this.states.keys().next().value!);
    return { resultType: "input_required", inputRequests: { [q.key]: { method: "elicitation/create", params: { mode: "form", ...q.request } } }, requestState };
  }

  private elicitFor(params: Record<string, unknown>, tool: string, args: unknown, signal: AbortSignal, modern: { capabilities: unknown } | null): Elicit | null {
    if (!modern) return canElicitForm(this.legacyCapabilities) && this.out ? (_key, request) => this.ask(request, signal) : null;
    if (!canElicitForm(modern.capabilities)) return null;
    const answers = this.answers(params, tool, args);
    return async (key, request) => {
      const r = elicitResult(answers?.[key]);
      if (r) return r;
      throw new InputRequired(key, request);
    };
  }

  private limited(list: number[], max: number): boolean {
    const now = Date.now();
    while (list.length && now - list[0] > 60_000) list.shift();
    if (list.length >= max) return true;
    list.push(now);
    return false;
  }

  private async call(params: Record<string, unknown>, signal: AbortSignal, modern: { capabilities: unknown } | null): Promise<Record<string, unknown>> {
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
      const out = await tool.run(args as Record<string, unknown>, { signal, elicit: this.elicitFor(params, tool.name, args, signal, modern) });
      return { content: [{ type: "text", text: JSON.stringify(out, null, 2) }], structuredContent: out, isError: false };
    } catch (e) {
      if (e instanceof InputRequired) return this.inputRequired(e, tool.name, args);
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
  server.attach(send);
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
    server.attach(null);
    if (ownStdout) {
      process.stdout.write = restore;
      console.log = consoleLog;
    }
  }
}
