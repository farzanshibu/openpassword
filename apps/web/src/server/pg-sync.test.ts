// Unit tests of the SQL translation for PostgreSQL (pg-sync.ts). The queries themselves are tested end to end:
// scripts/ci.sh e2e with CI_DATABASE_URL runs every suite on PostgreSQL.
import assert from "node:assert/strict";
import test from "node:test";
import { isWrite, mixedCaseNames, pgDDL, pgPlaceholders } from "./pg-sync.ts";

test("placeholders: ? and ?NNN numbered the way SQLite numbers them", () => {
  assert.equal(pgPlaceholders("SELECT * FROM t WHERE a = ? AND b = ?"), "SELECT * FROM t WHERE a = $1 AND b = $2");
  assert.equal(pgPlaceholders("SELECT ?1 UNION SELECT ?1"), "SELECT $1 UNION SELECT $1");
  // a bare ? after ?3 is ?4
  assert.equal(pgPlaceholders("VALUES (?, ?3, ?)"), "VALUES ($1, $3, $4)");
});

test("placeholders: literals, quoted identifiers and comments are left alone", () => {
  assert.equal(pgPlaceholders("SELECT '?', 'it''s ?', \"a?\" FROM t WHERE x = ?"), "SELECT '?', 'it''s ?', \"a?\" FROM t WHERE x = $1");
  assert.equal(pgPlaceholders("SELECT ? -- what?\n, ? /* ? */"), "SELECT $1 -- what?\n, $2 /* ? */");
});

test("writes are recognised (they take the write lock outside a transaction)", () => {
  for (const w of ["INSERT INTO t VALUES (?)", "  update t set a = 1", "DELETE FROM t RETURNING id", "WITH x AS (SELECT 1) DELETE FROM t", "CREATE TABLE t (a TEXT)"]) {
    assert.ok(isWrite(w), w);
  }
  for (const r of ["SELECT 1", "WITH x AS (SELECT 1) SELECT * FROM x", "SELECT updated_at FROM items"]) assert.ok(!isWrite(r), r);
});

test("DDL: 64-bit integers, byte-order text, no WITHOUT ROWID", () => {
  assert.equal(
    pgDDL("CREATE TABLE t (\n  key TEXT PRIMARY KEY,\n  n INTEGER NOT NULL DEFAULT 0\n) WITHOUT ROWID;\nALTER TABLE u ADD COLUMN x INTEGER;"),
    'CREATE TABLE t (\n  key TEXT COLLATE "C" PRIMARY KEY,\n  n BIGINT NOT NULL DEFAULT 0\n);\nALTER TABLE u ADD COLUMN x BIGINT;',
  );
});

test("mixed-case aliases (folded to lowercase by PostgreSQL) are found, keywords and literals aren't", () => {
  assert.deepEqual([...(mixedCaseNames("SELECT vault_id vaultId, permission AS itemCount FROM t WHERE x = 'fooBar' -- notMe")?.entries() ?? [])], [
    ["vaultid", "vaultId"],
    ["itemcount", "itemCount"],
  ]);
  assert.equal(mixedCaseNames("SELECT COUNT(*) n FROM users WHERE id = ?"), null);
});
