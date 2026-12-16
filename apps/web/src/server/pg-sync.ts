/**
 * A synchronous PostgreSQL client, so the server's database calls (`one`, `all`, `run`, `tx` in db.ts) keep the same
 * synchronous shape on PostgreSQL as on SQLite.
 *
 * How: the `pg` driver runs in a worker thread with one connection. A call posts the query to the worker and blocks
 * the calling thread on a shared Int32Array (Atomics.wait) until the worker has posted the result back, which is then
 * taken off the port synchronously (receiveMessageOnPort). While a query runs, this thread does nothing else — exactly
 * like node:sqlite, whose calls also block — so code written for SQLite (no awaits between a read and the write that
 * depends on it) keeps working unchanged. The cost is a thread hop (tens of microseconds) on top of the network round
 * trip per statement, and no overlap between queries of one server process; several processes behind a load balancer
 * are how a PostgreSQL deployment scales.
 *
 * Writes follow SQLite's model of one writer at a time, across every server process: a transaction (`begin`) and each
 * write outside one (`write`) first take a transaction-scoped advisory lock (WRITE_LOCK), so a transaction never sees
 * another process's writes between its statements (SQLite's BEGIN IMMEDIATE), and rows become visible in the order
 * their identity values were drawn (events.ts pages by them). Reads take no lock.
 *
 * No `server-only` import: the end-to-end tests use this module to reach the database too.
 */
import { createRequire } from "node:module";
import path from "node:path";
import { MessageChannel, Worker, receiveMessageOnPort, type MessagePort } from "node:worker_threads";

export type Param = string | number | null;
export interface PgResult<T = Record<string, unknown>> {
  rows: T[];
  rowCount: number;
}

/** Advisory lock key (an arbitrary constant: "opw" + 1) held by every writing transaction. */
export const WRITE_LOCK = 0x6f707701;

/** Time a call may take (including waiting for the write lock) before it fails. */
const CALL_TIMEOUT_MS = Number(process.env.OPENPASSWORD_DB_TIMEOUT_MS) > 0 ? Number(process.env.OPENPASSWORD_DB_TIMEOUT_MS) : 120_000;

// The worker, as CommonJS source (an eval worker needs no file on disk, so it works the same from the Next.js build,
// the standalone server and the tests).
const WORKER_SOURCE = String.raw`
const { workerData } = require("node:worker_threads");
const { url, pgPath, signal: signalBuffer, port, writeLock, appName } = workerData;
const pg = require(pgPath);
const signal = new Int32Array(signalBuffer);

// Results in the shapes node:sqlite returns: 64-bit integers and numerics (COUNT, SUM, BIGINT columns) as numbers,
// booleans (comparisons, EXISTS) as 1/0.
const parsers = {
  20: (v) => Number(v),
  1700: (v) => Number(v),
  16: (v) => (v === "t" ? 1 : 0),
};
const types = { getTypeParser: (oid, format) => parsers[oid] || pg.types.getTypeParser(oid, format) };

let client = null;
// A transaction is open on the connection; the connection was lost while it was (so the server rolled it back, and
// what follows mustn't run on a new connection as if nothing happened).
let txOpen = false;
let txLost = false;
function forget(c) {
  if (client !== c) return;
  client = null;
  if (txOpen) txLost = true;
}
async function connection() {
  if (client) return client;
  if (txOpen) {
    txLost = true;
    throw new Error("The connection to PostgreSQL was lost during a transaction, which was rolled back.");
  }
  const c = new pg.Client({ connectionString: url, types, application_name: appName, connectionTimeoutMillis: 15000 });
  // A connection lost while idle: forget it, the next call reconnects.
  c.on("error", () => forget(c));
  await c.connect();
  // A server process that stopped mid-transaction mustn't hold the write lock for long; nor may a lock wait last
  // longer than callers wait for an answer.
  await c.query("SET idle_in_transaction_session_timeout = '60s'; SET lock_timeout = '60s'");
  client = c;
  return c;
}

const LOCK = "SELECT pg_advisory_xact_lock(" + writeLock + ")";
const result = (r) => ({ rows: r.rows || [], rowCount: r.rowCount == null ? 0 : r.rowCount });

// BEGIN, then wait for the write lock; if the wait fails (lock_timeout), end the transaction it started.
async function beginLocked(c) {
  try {
    await c.query("BEGIN; " + LOCK);
  } catch (e) {
    await c.query("ROLLBACK").catch(() => {});
    throw e;
  }
}

async function handle(m) {
  if (txLost) {
    // only the end of the lost transaction is expected now; anything else fails until it comes
    if (m.op === "rollback" || m.op === "commit" || m.op === "close") {
      txLost = txOpen = false;
      if (m.op === "commit") throw new Error("The connection to PostgreSQL was lost during a transaction, which was rolled back.");
      if (m.op === "rollback") return { rows: [], rowCount: 0 };
    } else {
      throw new Error("The connection to PostgreSQL was lost during a transaction, which was rolled back.");
    }
  }
  const c = await connection();
  switch (m.op) {
    case "query":
      return result(await c.query({ text: m.sql, values: m.params }));
    case "exec":
      await c.query(m.sql);
      return { rows: [], rowCount: 0 };
    case "write": {
      await beginLocked(c);
      try {
        const r = await c.query({ text: m.sql, values: m.params });
        await c.query("COMMIT");
        return result(r);
      } catch (e) {
        await c.query("ROLLBACK").catch(() => {});
        throw e;
      }
    }
    case "begin":
      await beginLocked(c);
      txOpen = true;
      return { rows: [], rowCount: 0 };
    case "commit":
      try {
        await c.query("COMMIT");
      } finally {
        txOpen = false;
      }
      return { rows: [], rowCount: 0 };
    case "rollback":
      try {
        await c.query("ROLLBACK");
      } finally {
        txOpen = false;
      }
      return { rows: [], rowCount: 0 };
    case "close":
      if (client) await client.end().catch(() => {});
      client = null;
      return { rows: [], rowCount: 0 };
    default:
      throw new Error("unknown operation " + m.op);
  }
}

function reply(id, payload) {
  port.postMessage({ id, ...payload });
  Atomics.store(signal, 0, id);
  Atomics.notify(signal, 0);
}

// One call at a time, in order (the caller blocks until each answer anyway).
let chain = Promise.resolve();
port.on("message", (m) => {
  chain = chain.then(async () => {
    try {
      reply(m.id, await handle(m));
    } catch (e) {
      // Connection-level failures (no SQLSTATE) leave the connection unusable: start over on the next call.
      if (!e || !e.code || /^(08|57P)/.test(String(e.code))) {
        const c = client;
        if (c) {
          forget(c);
          c.end().catch(() => {});
        }
      }
      reply(m.id, {
        error: {
          message: (e && e.message) || String(e),
          code: e && e.code,
          detail: e && e.detail,
          constraint: e && e.constraint,
          table: e && e.table,
          column: e && e.column,
        },
      });
    }
  });
});
process.on("exit", () => {
  Atomics.store(signal, 0, -1);
  Atomics.notify(signal, 0);
});
`;

/** Where the `pg` package is: next to the running server (or the current directory), else next to this file. */
function resolvePg(): string {
  const bases = [path.join(process.cwd(), "noop.js")];
  try {
    if (typeof __filename === "string") bases.push(__filename);
  } catch {
    /* ESM */
  }
  for (const base of bases) {
    try {
      return createRequire(base).resolve("pg");
    } catch {
      /* next */
    }
  }
  throw new Error("DATABASE_URL points to PostgreSQL, but the `pg` package isn't installed next to the server.");
}

export interface PgError extends Error {
  /** SQLSTATE, e.g. 23505 for a unique violation */
  code?: string;
  detail?: string;
  constraint?: string;
}

export class PgSync {
  private worker: Worker | null = null;
  private port: MessagePort | null = null;
  private readonly signal = new Int32Array(new SharedArrayBuffer(4));
  private seq = 0;
  private readonly url: string;
  private readonly appName: string;

  constructor(url: string, opts: { appName?: string } = {}) {
    this.url = url;
    this.appName = opts.appName ?? "openpassword";
  }

  private start() {
    const { port1, port2 } = new MessageChannel();
    const worker = new Worker(WORKER_SOURCE, {
      eval: true,
      workerData: { url: this.url, pgPath: resolvePg(), signal: this.signal.buffer, port: port2, writeLock: WRITE_LOCK, appName: this.appName },
      transferList: [port2],
    });
    // Neither keeps the process alive.
    worker.unref();
    port1.unref();
    this.worker = worker;
    this.port = port1;
  }

  /** Stops the worker (its connection goes with it; an open transaction is rolled back by the server). */
  private reset() {
    const w = this.worker;
    this.worker = null;
    this.port?.close();
    this.port = null;
    if (w) void w.terminate();
  }

  private call(msg: { op: string; sql?: string; params?: Param[] }): PgResult {
    if (!this.worker) this.start();
    const id = (this.seq = (this.seq % 0x7ffffffe) + 1);
    Atomics.store(this.signal, 0, 0);
    this.port!.postMessage({ ...msg, id });
    const deadline = Date.now() + CALL_TIMEOUT_MS;
    for (;;) {
      const got = receiveMessageOnPort(this.port!);
      if (got) {
        const r = got.message as { id: number; rows: unknown[]; rowCount: number; error?: { message: string; code?: string; detail?: string; constraint?: string } };
        if (r.id !== id) continue; // an answer to a call that timed out
        if (r.error) {
          const e = new Error(r.error.message) as PgError;
          Object.assign(e, { code: r.error.code, detail: r.error.detail, constraint: r.error.constraint });
          throw e;
        }
        return { rows: r.rows as Record<string, unknown>[], rowCount: r.rowCount };
      }
      if (Atomics.load(this.signal, 0) === -1) {
        this.reset();
        throw new Error("The PostgreSQL worker stopped unexpectedly.");
      }
      const left = deadline - Date.now();
      if (left <= 0) {
        this.reset();
        throw new Error(`PostgreSQL didn't answer within ${Math.round(CALL_TIMEOUT_MS / 1000)} seconds.`);
      }
      Atomics.wait(this.signal, 0, 0, Math.min(left, 1000));
    }
  }

  /** One statement with $1… placeholders, as is (inside a transaction, or a read). */
  query<T = Record<string, unknown>>(sql: string, params: Param[] = []): PgResult<T> {
    return this.call({ op: "query", sql, params }) as PgResult<T>;
  }

  /** One writing statement outside a transaction: in its own transaction, holding the write lock. */
  write<T = Record<string, unknown>>(sql: string, params: Param[] = []): PgResult<T> {
    return this.call({ op: "write", sql, params }) as PgResult<T>;
  }

  /** Several statements without parameters (DDL). */
  exec(sql: string) {
    this.call({ op: "exec", sql });
  }

  /** BEGIN, then wait for the write lock. */
  begin() {
    this.call({ op: "begin" });
  }

  commit() {
    this.call({ op: "commit" });
  }

  rollback() {
    this.call({ op: "rollback" });
  }

  close() {
    if (!this.worker) return;
    try {
      this.call({ op: "close" });
    } finally {
      this.reset();
    }
  }
}

/**
 * SQLite placeholders (`?`, `?NNN`) as PostgreSQL's ($1…), with SQLite's numbering: a bare `?` is one more than the
 * largest number used before it. String literals, quoted identifiers and comments are left alone.
 */
export function pgPlaceholders(sql: string): string {
  let out = "";
  let max = 0;
  let i = 0;
  while (i < sql.length) {
    const c = sql[i];
    if (c === "'" || c === '"') {
      let j = i + 1;
      while (j < sql.length) {
        if (sql[j] === c) {
          if (sql[j + 1] === c) {
            j += 2;
            continue;
          }
          break;
        }
        j++;
      }
      out += sql.slice(i, j + 1);
      i = j + 1;
      continue;
    }
    if (c === "-" && sql[i + 1] === "-") {
      const nl = sql.indexOf("\n", i);
      const end = nl < 0 ? sql.length : nl;
      out += sql.slice(i, end);
      i = end;
      continue;
    }
    if (c === "/" && sql[i + 1] === "*") {
      const close = sql.indexOf("*/", i + 2);
      const end = close < 0 ? sql.length : close + 2;
      out += sql.slice(i, end);
      i = end;
      continue;
    }
    if (c === "?") {
      let j = i + 1;
      while (j < sql.length && sql[j] >= "0" && sql[j] <= "9") j++;
      const n = j > i + 1 ? Number(sql.slice(i + 1, j)) : max + 1;
      if (n > max) max = n;
      out += "$" + n;
      i = j;
      continue;
    }
    out += c;
    i++;
  }
  return out;
}

/**
 * Mixed-case names in a statement (`SELECT vault_id vaultId …`), by their lowercase form: SQLite returns an alias as
 * written, PostgreSQL folds unquoted names to lowercase, so result keys are renamed back. Column names are snake_case
 * and keywords upper case, so mixed-case words are aliases. Literals and comments are skipped.
 */
export function mixedCaseNames(sql: string): Map<string, string> | null {
  const names = new Map<string, string>();
  const code = sql.replace(/'(?:[^']|'')*'|"(?:[^"]|"")*"|--[^\n]*|\/\*[\s\S]*?\*\//g, " ");
  for (const [w] of code.matchAll(/\b[A-Za-z_][A-Za-z0-9_]*\b/g)) if (/[a-z]/.test(w) && /[A-Z]/.test(w)) names.set(w.toLowerCase(), w);
  return names.size ? names : null;
}

/** Whether a statement writes (and so, outside a transaction, needs the write lock). */
export const isWrite = (sql: string) => /^\s*(?:INSERT|UPDATE|DELETE|REPLACE|CREATE|ALTER|DROP)\b/i.test(sql) || /^\s*WITH\b[\s\S]*\b(?:INSERT|UPDATE|DELETE)\b/i.test(sql);

/**
 * The schema's SQLite DDL (db.ts) as PostgreSQL DDL: 64-bit integers (timestamps are milliseconds), byte-order text
 * comparison and sorting like SQLite's BINARY collation, and no WITHOUT ROWID.
 */
export function pgDDL(sql: string): string {
  return sql
    .replace(/\bINTEGER\b/g, "BIGINT")
    .replace(/\bTEXT\b/g, 'TEXT COLLATE "C"')
    .replace(/\)\s*WITHOUT ROWID/g, ")");
}
