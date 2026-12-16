/**
 * Database migration test against a built standalone server (NEXT_OUTPUT=standalone):
 *
 *   node --experimental-strip-types --no-warnings scripts/test-migrations.ts <standalone dir> [--fixture <v2 data dir>]
 *
 * <standalone dir> holds apps/web/server.js (a copy of apps/web/.next/standalone plus static/public).
 *
 * 1. A new server creates a current database; an account with items and an attachment is added through the API.
 * 2. That database is turned into a schema v2 database (the objects later migrations added are dropped, and the
 *    remaining schema is checked against the frozen v2 schema in db.ts). Starting the server upgrades it:
 *    every v2 table's rows are unchanged, a pre-migration snapshot with the v2 data sits next to it, the new
 *    indexes exist, and the account signs in, syncs, decrypts its items and its attachment.
 *    A v8 database (before service account expiry and rotation, v9) upgrades with its service account still working.
 * 3. Two servers starting at once on a v2 database: one migrates, both come up, one snapshot.
 * 4. A v2 backup (scripts/backup.mjs) restores with scripts/restore.mjs and is upgraded when the server starts.
 * 5. A database from a newer version (v4+) and one from before v2 are refused: the server exits with a clear
 *    message and leaves the file alone.
 * --fixture: also upgrades a copy of a data directory written by a real v2 server and compares its rows.
 */
import assert from "node:assert/strict";
import { spawn, spawnSync, type ChildProcess } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { parseArgs } from "node:util";
import { DatabaseSync } from "node:sqlite";
import {
  ApiClient,
  KeyRing,
  applySync,
  createAccountMaterial,
  decryptFile,
  encryptFile,
  fileDigest,
  encryptItem,
  generateSecretKey,
  login,
  newItem,
  newVaultRecord,
} from "../packages/core/src/index.ts";

const ROOT = path.resolve(path.dirname(new URL(import.meta.url).pathname), "..");
const { values, positionals } = parseArgs({ allowPositionals: true, options: { fixture: { type: "string" }, port: { type: "string", default: "3480" } } });
const SERVER = path.resolve(positionals[0] ?? "");
if (!fs.existsSync(path.join(SERVER, "apps/web/server.js"))) {
  console.error("usage: test-migrations.ts <standalone server dir> [--fixture <v2 data dir>]");
  process.exit(2);
}
const PORT = Number(values.port);
const WORK = fs.mkdtempSync(path.join(process.env.CI_WORK_DIR ?? os.tmpdir(), "opw-migrations-"));

const dbSrc = fs.readFileSync(path.join(ROOT, "apps/web/src/server/db.ts"), "utf8");
const SCHEMA_VERSION = Number(/const SCHEMA_VERSION\s*=\s*(\d+)/.exec(dbSrc)![1]);
const BASE_SCHEMA = /const BASE_SCHEMA = `([\s\S]*?)`;/.exec(dbSrc)![1];

let passed = 0;
const step = async (name: string, fn: () => Promise<void>) => {
  await fn();
  passed++;
  console.log(`  ✓ ${name}`);
};

// ───────────────────────────── helpers ─────────────────────────────

interface Server {
  child: ChildProcess;
  out: () => string;
  exited: Promise<number | null>;
  port: number;
}

function start(dataDir: string, port = PORT): Server {
  let out = "";
  const child = spawn(process.execPath, [path.join(SERVER, "apps/web/server.js")], {
    env: { ...process.env, DATABASE_URL: "", PORT: String(port), HOSTNAME: "127.0.0.1", OPENPASSWORD_DATA_DIR: dataDir, NODE_ENV: "production", LOG_FORMAT: "json", SIGNUP_EMAIL_VERIFICATION: "false", SMTP_URL: "" },
    stdio: ["ignore", "pipe", "pipe"],
  });
  child.stdout!.on("data", (d) => (out += d));
  child.stderr!.on("data", (d) => (out += d));
  const exited = new Promise<number | null>((r) => child.on("exit", (code) => r(code)));
  return { child, out: () => out, exited, port };
}

async function healthy(s: Server, timeoutMs = 30_000) {
  const deadline = Date.now() + timeoutMs;
  let exited = false;
  void s.exited.then(() => (exited = true));
  while (Date.now() < deadline && !exited) {
    try {
      const r = await fetch(`http://127.0.0.1:${s.port}/api/health`);
      if (r.ok) return (await r.json()) as { status: string; version: string; schemaVersion: number };
    } catch {
      /* not up yet */
    }
    await new Promise((r) => setTimeout(r, 200));
  }
  throw new Error(`server didn't become healthy:\n${s.out()}`);
}

async function stop(s: Server) {
  s.child.kill("SIGTERM");
  await Promise.race([s.exited, new Promise((r) => setTimeout(r, 10_000))]);
  if (s.child.exitCode === null) s.child.kill("SIGKILL");
}

const open = (dir: string) => new DatabaseSync(path.join(dir, "openpassword.db"));
const userVersion = (dir: string) => {
  const d = open(dir);
  try {
    return (d.prepare("PRAGMA user_version").get() as { user_version: number }).user_version;
  } finally {
    d.close();
  }
};

/** Tables, indexes and triggers of the frozen v2 schema. */
function v2Objects(): Map<string, string> {
  const d = new DatabaseSync(":memory:");
  d.exec(BASE_SCHEMA);
  const m = new Map((d.prepare("SELECT name, sql FROM sqlite_master WHERE sql IS NOT NULL").all() as { name: string; sql: string }[]).map((r) => [r.name, r.sql]));
  d.close();
  return m;
}
const V2 = v2Objects();
const V2_TABLES = [...V2.keys()].filter((n) => /^CREATE TABLE/i.test(V2.get(n)!));
/** The columns each table had in v2 (later migrations may add more). */
const V2_COLUMNS: Record<string, string[]> = (() => {
  const d = new DatabaseSync(":memory:");
  d.exec(BASE_SCHEMA);
  const out = Object.fromEntries(V2_TABLES.map((t) => [t, (d.prepare(`PRAGMA table_info("${t}")`).all() as { name: string }[]).map((c) => c.name)]));
  d.close();
  return out;
})();

/** Row count + SHA-256 of every row of every v2 table (v2 columns only). */
function fingerprint(file: string): Record<string, string> {
  const d = new DatabaseSync(file, { readOnly: true });
  try {
    const out: Record<string, string> = {};
    for (const t of V2_TABLES) {
      const rows = d.prepare(`SELECT ${V2_COLUMNS[t].map((c) => `"${c}"`).join(", ")} FROM "${t}" ORDER BY rowid`).all();
      out[t] = `${rows.length}:${crypto.createHash("sha256").update(JSON.stringify(rows)).digest("hex").slice(0, 16)}`;
    }
    return out;
  } finally {
    d.close();
  }
}

/** Turns a current database into the v2 database it would have been: drops what migrations added. */
function downgradeToV2(dir: string) {
  const d = open(dir);
  try {
    d.exec("PRAGMA wal_checkpoint(TRUNCATE)");
    const objs = d.prepare("SELECT type, name FROM sqlite_master WHERE sql IS NOT NULL").all() as { type: string; name: string }[];
    for (const o of objs) if (!V2.has(o.name)) d.exec(`DROP ${o.type.toUpperCase()} IF EXISTS "${o.name}"`);
    // Columns later migrations added to v2 tables.
    for (const t of V2_TABLES) {
      for (const { name } of d.prepare(`PRAGMA table_info("${t}")`).all() as { name: string }[]) {
        if (!V2_COLUMNS[t].includes(name)) d.exec(`ALTER TABLE "${t}" DROP COLUMN "${name}"`);
      }
    }
    d.exec("PRAGMA user_version = 2");
    const now = new Map((d.prepare("SELECT name, sql FROM sqlite_master WHERE sql IS NOT NULL").all() as { name: string; sql: string }[]).map((r) => [r.name, r.sql]));
    assert.deepEqual([...now.keys()].sort(), [...V2.keys()].sort(), "objects of the downgraded database = the v2 schema");
    for (const [n, sql] of V2) assert.equal(now.get(n)!.replace(/\s+/g, " "), sql.replace(/\s+/g, " "), `v2 definition of ${n}`);
  } finally {
    d.close();
  }
}

const snapshots = (dir: string) => fs.readdirSync(dir).filter((f) => /^openpassword-v\d+-pre-migration-.*\.db$/.test(f));
const copyDir = (from: string, to: string) => fs.cpSync(from, to, { recursive: true });
const indexes = (dir: string) => {
  const d = open(dir);
  try {
    return new Set((d.prepare("SELECT name FROM sqlite_master WHERE type IN ('index','table')").all() as { name: string }[]).map((r) => r.name));
  } finally {
    d.close();
  }
};

// ───────────────────────────── 1. a current database with data ─────────────────────────────

console.log(`Migration tests (schema v${SCHEMA_VERSION}) with ${SERVER}; work dir ${WORK}`);
const A = path.join(WORK, "a");
const email = `migrate-${Date.now().toString(36)}@example.com`;
const password = "migration test passphrase 7";
const secretKey = generateSecretKey();
const titles = Array.from({ length: 25 }, (_, i) => `Item ${i}`);
const attachment = new Uint8Array(crypto.randomBytes(5000));
let fileId = "";
const service = { email: `svc-migrate-${Date.now().toString(36)}@service.openpassword.local`, password: "migration service token password 9", secretKey: generateSecretKey() };

await step(`a new server creates a v${SCHEMA_VERSION} database; account, ${titles.length} items and an attachment added`, async () => {
  const s = start(A);
  try {
    const h = await healthy(s);
    assert.equal(h.schemaVersion, SCHEMA_VERSION);
    assert.match(h.version, /^\d+\.\d+\.\d+/);
    const api = new ApiClient({ baseUrl: `http://127.0.0.1:${PORT}` });
    const m = await createAccountMaterial(email, password, secretKey);
    const personal = await newVaultRecord({ name: "Personal", description: "", icon: "personal", color: "#4f7cff" }, "personal", m.keys.publicKey);
    const sess = await api.signup({
      account: { name: "Migrations", type: "individual" },
      user: { name: "Migrations", email },
      salt: m.salt,
      iterations: m.iterations,
      verifier: m.verifier,
      keyset: m.keyset,
      vault: { id: personal.record.id, encAttrs: personal.record.encAttrs, encVaultKey: personal.record.encVaultKey },
      deviceName: "migrations",
    });
    api.token = sess.token;
    for (const t of titles) {
      const it = newItem("LOGIN", personal.record.id);
      it.title = t;
      await api.putItem(it.id, { vaultId: personal.record.id, ...(await encryptItem(personal.key, it)), baseVersion: 0 });
    }
    const enc = await encryptFile(personal.key, attachment);
    fileId = (await api.uploadFile(personal.record.id, enc)).id;
    const sa = await createAccountMaterial(service.email, service.password, service.secretKey);
    await api.createServiceAccount({ name: "Migrations CI", email: service.email, salt: sa.salt, iterations: sa.iterations, verifier: sa.verifier, keyset: sa.keyset });
  } finally {
    await stop(s);
  }
});

/** Signs in on a fresh client and checks every item and the attachment decrypt. */
async function verifyAccount(port: number) {
  const api = new ApiClient({ baseUrl: `http://127.0.0.1:${port}` });
  const r = await login(api, { email, secretKey, password }, "migrations check");
  assert.ok("keys" in r && r.keys, "signed in");
  const ring = new KeyRing(r.keys!);
  const st = await applySync(ring, await api.sync(), {}, true);
  assert.deepEqual(Object.values(st.items).map((i) => i.title).sort(), [...titles].sort());
  const vaultId = st.vaults[0].id;
  const bytes = await decryptFile(ring.vaultKeys.get(vaultId)!, await api.downloadFile(fileId), { sha256: await fileDigest(new Uint8Array(attachment)) });
  assert.ok(Buffer.from(bytes).equals(Buffer.from(attachment)), "attachment decrypts to the original bytes");
}

// ───────────────────────────── 2. v2 → current ─────────────────────────────

const V2DIR = path.join(WORK, "v2");
await step("the database turned into a genuine v2 database (schema identical to the frozen v2 schema)", async () => {
  downgradeToV2(A);
  copyDir(A, V2DIR);
  assert.equal(userVersion(V2DIR), 2);
});

const B = path.join(WORK, "b");
await step(`a v2 database is upgraded to v${SCHEMA_VERSION} at startup with its data intact and a snapshot next to it`, async () => {
  copyDir(V2DIR, B);
  const before = fingerprint(path.join(B, "openpassword.db"));
  const s = start(B);
  try {
    const h = await healthy(s);
    assert.equal(h.schemaVersion, SCHEMA_VERSION);
    assert.equal(userVersion(B), SCHEMA_VERSION);
    assert.match(s.out(), /database upgraded/);
    const snaps = snapshots(B);
    assert.equal(snaps.length, 1, "one pre-migration snapshot");
    assert.match(snaps[0], /^openpassword-v2-pre-migration-/);
    const snap = path.join(B, snaps[0]);
    assert.equal((fs.statSync(snap).mode & 0o777).toString(8), "600");
    const sd = new DatabaseSync(snap, { readOnly: true });
    assert.equal((sd.prepare("PRAGMA user_version").get() as { user_version: number }).user_version, 2);
    sd.close();
    assert.deepEqual(fingerprint(snap), before, "snapshot = the v2 data");
    // The running server holds the database open; read a consistent copy.
    const now = indexes(B);
    for (const n of ["sessions_user", "items_trashed", "activity_account_user", "email_verifications_expires", "rate_limits", "files_account"]) {
      assert.ok(now.has(n), `has ${n}`);
    }
    await verifyAccount(PORT);
  } finally {
    await stop(s);
  }
  const after = fingerprint(path.join(B, "openpassword.db"));
  // Signing in adds a session and activity rows; everything that existed before is unchanged.
  for (const t of V2_TABLES) if (!["sessions", "activity", "users"].includes(t)) assert.equal(after[t], before[t], `rows of ${t} unchanged`);
  const d = open(B);
  const users = d.prepare("SELECT id, email, srp_verifier, keyset FROM users ORDER BY rowid").all();
  d.close();
  const sd = new DatabaseSync(path.join(B, snapshots(B)[0]), { readOnly: true });
  assert.deepEqual(users, sd.prepare("SELECT id, email, srp_verifier, keyset FROM users ORDER BY rowid").all(), "users unchanged (apart from last sign-in time)");
  sd.close();
});

await step("restarting an upgraded server migrates nothing and takes no new snapshot", async () => {
  const s = start(B);
  try {
    await healthy(s);
    assert.doesNotMatch(s.out(), /database upgraded/);
    assert.equal(snapshots(B).length, 1);
  } finally {
    await stop(s);
  }
});

await step("v9: a v8 database gains service account expiry and rotation times; existing tokens keep working", async () => {
  const N = path.join(WORK, "n");
  copyDir(B, N);
  for (const f of snapshots(N)) fs.rmSync(path.join(N, f));
  const d = open(N);
  d.exec("ALTER TABLE users DROP COLUMN token_expires_at");
  d.exec("ALTER TABLE users DROP COLUMN token_rotated_at");
  d.exec("PRAGMA user_version = 8");
  d.exec("PRAGMA wal_checkpoint(TRUNCATE)");
  d.close();
  const s = start(N);
  try {
    assert.equal((await healthy(s)).schemaVersion, SCHEMA_VERSION);
    assert.match(s.out(), /database upgraded/);
    assert.match(snapshots(N)[0], /^openpassword-v8-pre-migration-/);
    const r = await login(new ApiClient({ baseUrl: `http://127.0.0.1:${PORT}` }), service, "migrations service");
    assert.ok(r.session.token, "the service account signs in");
    const c = open(N);
    const row = c.prepare("SELECT token_expires_at, token_rotated_at FROM users WHERE email = ?").get(service.email) as { token_expires_at: number | null; token_rotated_at: number | null };
    c.close();
    assert.deepEqual({ ...row }, { token_expires_at: null, token_rotated_at: null }, "no expiry date until someone sets one");
  } finally {
    await stop(s);
  }
});

// ───────────────────────────── 2b. vault model (schema v5) ─────────────────────────────

await step("v5: view/edit/manage grants become permission bitmasks; orphaned attachments are removed (rows and files)", async () => {
  const M = path.join(WORK, "m");
  copyDir(V2DIR, M);
  const d = open(M);
  const user = d.prepare("SELECT id, account_id FROM users LIMIT 1").get() as { id: string; account_id: string };
  const now = Date.now();
  const vaultRow = d.prepare("INSERT INTO vaults (id, account_id, type, enc_attrs, created_by, created_at, updated_at) VALUES (?,?,?,?,?,?,?)");
  const grant = d.prepare("INSERT INTO vault_access (vault_id, user_id, enc_vault_key, permission, granted_at) VALUES (?,?,?,?,?)");
  for (const [id, level] of [["legacyviewvault1", "view"], ["legacyeditvault1", "edit"], ["legacymanagevault", "manage"]]) {
    vaultRow.run(id, user.account_id, "shared", JSON.stringify({ iv: "x", ct: "y" }), user.id, now + 1000, now + 1000);
    grant.run(id, user.id, "not-a-real-key", level, now);
  }
  d.prepare("INSERT INTO groups_ (id, account_id, name, description, builtin, created_at) VALUES (?,?,?,?,0,?)").run("legacygroup00001", user.account_id, "Legacy", "", now);
  d.prepare("INSERT INTO vault_group_access (vault_id, group_id, enc_vault_key, permission, granted_at) VALUES (?,?,?,?,?)").run("legacyviewvault1", "legacygroup00001", "k", "edit", now);
  // an attachment row of a vault that no longer exists (e.g. a Personal vault of someone who deleted their account)
  const orphan = "orphanfile0000000001";
  d.prepare("INSERT INTO files (id, account_id, vault_id, user_id, size, created_at) VALUES (?,?,?,?,?,?)").run(orphan, user.account_id, "vaultthatisgone01", user.id, 777777, now);
  d.exec("PRAGMA wal_checkpoint(TRUNCATE)");
  d.close();
  const blob = path.join(M, "files", orphan);
  fs.writeFileSync(blob, crypto.randomBytes(777777));
  const old = new Date(Date.now() - 2 * 3600e3);
  fs.utimesSync(blob, old, old);
  // a stray encrypted file without any row (an upload that failed half-way), and a fresh one (maybe mid-upload)
  const stray = path.join(M, "files", "strayfile00000000001");
  fs.writeFileSync(stray, "x");
  fs.utimesSync(stray, old, old);
  const fresh = path.join(M, "files", "freshupload000000001");
  fs.writeFileSync(fresh, "x");

  const s = start(M);
  try {
    assert.equal((await healthy(s)).schemaVersion, SCHEMA_VERSION);
    const c = open(M);
    const perms = Object.fromEntries((c.prepare("SELECT vault_id, permission, permissions FROM vault_access WHERE user_id = ?").all(user.id) as { vault_id: string; permission: string; permissions: number }[]).map((r) => [r.vault_id, [r.permission, r.permissions]]));
    assert.deepEqual(perms.legacyviewvault1, ["view", 97], "view → view items + view and copy passwords + view item history");
    assert.deepEqual(perms.legacyeditvault1, ["edit", 2047], "edit → everything but manage vault");
    assert.deepEqual(perms.legacymanagevault, ["manage", 4095], "manage → all twelve");
    const personal = (c.prepare("SELECT a.permissions FROM vault_access a JOIN vaults v ON v.id = a.vault_id WHERE v.type = 'personal'").get() as { permissions: number }).permissions;
    assert.equal(personal, 4095, "Personal vault: manage → all");
    assert.equal((c.prepare("SELECT permissions FROM vault_group_access WHERE group_id = 'legacygroup00001'").get() as { permissions: number }).permissions, 2047);
    assert.equal(c.prepare("SELECT 1 FROM files WHERE id = ?").get(orphan), undefined, "orphaned attachment row removed");
    assert.ok(c.prepare("SELECT 1 FROM files WHERE id = ?").get(fileId), "the live attachment stays");
    for (const t of ["collections", "file_refs", "item_usage", "event_tokens"]) assert.ok(c.prepare("SELECT 1 FROM sqlite_master WHERE name = ?").get(t), `has ${t}`);
    c.close();
    // the clean-up at startup removed the orphan's and the stray encrypted files, not a fresh one or a live one
    const deadline = Date.now() + 10_000;
    while (fs.existsSync(blob) && Date.now() < deadline) await new Promise((r) => setTimeout(r, 100));
    assert.ok(!fs.existsSync(blob), "orphan's file removed");
    assert.ok(!fs.existsSync(stray), "stray file removed");
    assert.ok(fs.existsSync(fresh), "a file written in the last hour stays (an upload may be in progress)");
    assert.ok(fs.existsSync(path.join(M, "files", fileId)), "live attachment's file stays");
    // the legacy vaults above have made-up keys: the client skips them (quietly, here)
    const warn = console.warn;
    console.warn = () => {};
    try {
      await verifyAccount(PORT);
    } finally {
      console.warn = warn;
    }
    // the API reports the bitmask and the closest earlier level
    const api = new ApiClient({ baseUrl: `http://127.0.0.1:${PORT}` });
    await login(api, { email, secretKey, password }, "migrations check");
    const vaults = (await api.sync()).vaults;
    assert.equal(vaults.find((v) => v.id === "legacyviewvault1")?.permissions, 97, "only the direct grant (the person isn't in the legacy group)");
    assert.equal(vaults.find((v) => v.id === "legacyeditvault1")?.permission, "edit");
    assert.equal(vaults.find((v) => v.id === "legacyeditvault1")?.permissions, 2047);
  } finally {
    await stop(s);
  }
});

// ───────────────────────────── 3. concurrent startup ─────────────────────────────

await step("two servers starting at once on a v2 database: one migrates, both serve, one snapshot", async () => {
  const C = path.join(WORK, "c");
  copyDir(V2DIR, C);
  const s1 = start(C, PORT);
  const s2 = start(C, PORT + 1);
  try {
    const [h1, h2] = await Promise.all([healthy(s1), healthy(s2)]);
    assert.equal(h1.schemaVersion, SCHEMA_VERSION);
    assert.equal(h2.schemaVersion, SCHEMA_VERSION);
    assert.equal(snapshots(C).length, 1);
    assert.equal([s1.out(), s2.out()].filter((o) => /database upgraded/.test(o)).length, 1);
    await verifyAccount(PORT + 1);
  } finally {
    await Promise.all([stop(s1), stop(s2)]);
  }
});

// ───────────────────────────── 4. restore an old backup ─────────────────────────────

await step("a v2 backup restores and is upgraded when the server starts", async () => {
  const backups = path.join(WORK, "backups");
  const b = spawnSync(process.execPath, [path.join(ROOT, "scripts/backup.mjs"), "--data-dir", V2DIR, "--dir", backups], { encoding: "utf8" });
  assert.equal(b.status, 0, b.stderr);
  assert.match(b.stdout, /schema v2/);
  const archive = fs.readdirSync(backups).find((f) => f.endsWith(".tar.gz"))!;
  const D = path.join(WORK, "d");
  const r = spawnSync(process.execPath, [path.join(ROOT, "scripts/restore.mjs"), path.join(backups, archive), "--data-dir", D], { encoding: "utf8" });
  assert.equal(r.status, 0, r.stdout + r.stderr);
  assert.match(r.stdout, /upgrades it to v\d+ when it starts/);
  assert.equal(userVersion(D), 2);
  const s = start(D);
  try {
    assert.equal((await healthy(s)).schemaVersion, SCHEMA_VERSION);
    assert.equal(snapshots(D).length, 1);
    await verifyAccount(PORT);
  } finally {
    await stop(s);
  }
});

// ───────────────────────────── 5. refusals ─────────────────────────────

async function refused(dir: string, pattern: RegExp) {
  const before = fs.readFileSync(path.join(dir, "openpassword.db"));
  const s = start(dir);
  const code = await Promise.race([s.exited, new Promise<"timeout">((r) => setTimeout(() => r("timeout"), 30_000))]);
  if (code === "timeout") {
    await stop(s);
    throw new Error(`server didn't refuse the database:\n${s.out()}`);
  }
  assert.notEqual(code, 0, "exits with an error");
  assert.match(s.out(), pattern);
  assert.ok(fs.readFileSync(path.join(dir, "openpassword.db")).equals(before), "database file untouched");
  assert.equal(snapshots(dir).length, 0, "no snapshot");
}

await step(`a database from a newer version (v${SCHEMA_VERSION + 1}) is refused and left alone`, async () => {
  const E = path.join(WORK, "e");
  copyDir(B, E);
  for (const f of snapshots(E)) fs.rmSync(path.join(E, f));
  const d = open(E);
  d.exec(`PRAGMA user_version = ${SCHEMA_VERSION + 1}`);
  d.exec("PRAGMA wal_checkpoint(TRUNCATE)");
  d.close();
  await refused(E, new RegExp(`newer version of OpenPassword \\(schema v${SCHEMA_VERSION + 1}`));
});

await step("a database from before v2 is refused and left alone", async () => {
  const F = path.join(WORK, "f");
  copyDir(V2DIR, F);
  const d = open(F);
  d.exec("PRAGMA user_version = 1");
  d.exec("PRAGMA wal_checkpoint(TRUNCATE)");
  d.close();
  await refused(F, /early development version/);
});

// ───────────────────────────── optional: a database written by the real v2 server ─────────────────────────────

if (values.fixture) {
  await step("a data directory written by a real v2 server upgrades with every row intact", async () => {
    const G = path.join(WORK, "g");
    copyDir(path.resolve(values.fixture!), G);
    assert.equal(userVersion(G), 2);
    const before = fingerprint(path.join(G, "openpassword.db"));
    const s = start(G);
    try {
      assert.equal((await healthy(s)).schemaVersion, SCHEMA_VERSION);
    } finally {
      await stop(s);
    }
    assert.equal(userVersion(G), SCHEMA_VERSION);
    assert.deepEqual(fingerprint(path.join(G, "openpassword.db")), before);
    assert.equal(snapshots(G).length, 1);
    const c = new DatabaseSync(path.join(G, "openpassword.db"), { readOnly: true });
    assert.equal((c.prepare("PRAGMA integrity_check").get() as { integrity_check: string }).integrity_check, "ok");
    c.close();
  });
}

console.log(`\n${passed} passed`);
if (!process.env.KEEP_WORK) fs.rmSync(WORK, { recursive: true, force: true });
