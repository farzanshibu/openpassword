/**
 * The server's database, for end-to-end tests that simulate time passing or tamper with stored data: SQLite in the
 * server's data directory, or PostgreSQL when DATABASE_URL is set (the variable the server reads too). SQL is written
 * as for the server (db.ts): SQLite's, kept to what PostgreSQL also understands.
 */
import path from "node:path";
import { DatabaseSync } from "node:sqlite";
import { PgSync, isWrite, pgPlaceholders, type Param } from "../src/server/pg-sync.ts";

export interface TestDb {
  run(sql: string, ...params: Param[]): { changes: number };
  get<T = Record<string, unknown>>(sql: string, ...params: Param[]): T | undefined;
  all<T = Record<string, unknown>>(sql: string, ...params: Param[]): T[];
}

let pg: PgSync | null = null;

/** Each call opens and closes SQLite (the server keeps it open too); PostgreSQL keeps one connection per test run. */
export function testDb(dataDir: string): TestDb {
  const url = process.env.DATABASE_URL?.trim();
  if (url) {
    pg ??= new PgSync(url, { appName: "openpassword-tests" });
    const q = (sql: string, params: Param[]) => (isWrite(sql) ? pg!.write(pgPlaceholders(sql), params) : pg!.query(pgPlaceholders(sql), params));
    return {
      run: (sql, ...p) => ({ changes: q(sql, p).rowCount }),
      get: <T>(sql: string, ...p: Param[]) => q(sql, p).rows[0] as T | undefined,
      all: <T>(sql: string, ...p: Param[]) => q(sql, p).rows as T[],
    };
  }
  const file = path.join(dataDir, "openpassword.db");
  const withDb = <T>(fn: (d: DatabaseSync) => T): T => {
    const d = new DatabaseSync(file, { timeout: 5000 });
    try {
      return fn(d);
    } finally {
      d.close();
    }
  };
  return {
    run: (sql, ...p) => withDb((d) => ({ changes: Number(d.prepare(sql).run(...p).changes) })),
    get: <T>(sql: string, ...p: Param[]) => withDb((d) => d.prepare(sql).get(...p) as T | undefined),
    all: <T>(sql: string, ...p: Param[]) => withDb((d) => d.prepare(sql).all(...p) as T[]),
  };
}
