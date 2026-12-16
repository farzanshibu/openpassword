#!/usr/bin/env node
/**
 * For the server operator: let someone who lost every way in start over, in the cases self-service refuses (the only
 * owner of a shared account, a member of a team account, an account with service accounts). See
 * docs/account-security.md. Nothing is erased by this command: it prints a one-time link, and the person (who chooses
 * a new password there) completes it. Only that person's own data is erased, never anyone else's.
 *
 *   node scripts/reset-account.mjs <email> [--transfer-to <email>] [--data-dir <dir>] [--url <server URL>] [--yes]
 *
 * With DATABASE_URL set (PostgreSQL), it works on that database; the server secret comes from OPENPASSWORD_SERVER_SECRET
 * or server.secret in the data directory, as for the server.
 *
 * --transfer-to   when <email> is the only owner of an account other people use: makes this member an owner first
 * --yes           do it (without it, the command only says what it would do)
 */
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";
import { DB_FILE, dataDirFrom } from "./lib/backup-lib.mjs";

const args = process.argv.slice(2);
const option = (name) => {
  const i = args.indexOf(name);
  return i < 0 ? undefined : args.splice(i, 2)[1];
};
const transferTo = option("--transfer-to")?.trim().toLowerCase();
const dataDir = dataDirFrom(option("--data-dir"));
const url = (option("--url") ?? process.env.PUBLIC_URL ?? "http://localhost:3000").replace(/\/$/, "");
const yes = args.includes("--yes");
const email = args.find((a) => !a.startsWith("--"))?.trim().toLowerCase();

const fail = (message) => {
  console.error(message);
  process.exit(1);
};

if (!email) fail("Usage: node scripts/reset-account.mjs <email> [--transfer-to <email>] [--data-dir <dir>] [--url <server URL>] [--yes]");
const databaseUrl = process.env.DATABASE_URL?.trim();
const dbPath = path.join(dataDir, DB_FILE);
const secretPath = path.join(dataDir, "server.secret");
const secretFromEnv = process.env.OPENPASSWORD_SERVER_SECRET?.trim();
if ((!databaseUrl && !fs.existsSync(dbPath)) || (!secretFromEnv && !fs.existsSync(secretPath))) {
  fail(`No OpenPassword data in ${dataDir} (set OPENPASSWORD_DATA_DIR or --data-dir${databaseUrl ? ", or OPENPASSWORD_SERVER_SECRET" : ""}).`);
}
const serverSecret = secretFromEnv ? Buffer.from(secretFromEnv, "base64") : fs.readFileSync(secretPath);

/** The database, SQLite or PostgreSQL (DATABASE_URL), behind the same few async calls. */
async function openDatabase() {
  if (!databaseUrl) {
    const db = new DatabaseSync(dbPath, { timeout: 10_000 });
    db.exec("PRAGMA foreign_keys = ON");
    return {
      get: async (sql, ...p) => db.prepare(sql).get(...p),
      all: async (sql, ...p) => db.prepare(sql).all(...p),
      run: async (sql, ...p) => db.prepare(sql).run(...p),
      schemaVersion: async () => db.prepare("PRAGMA user_version").get().user_version,
      begin: async () => db.exec("BEGIN IMMEDIATE"),
      commit: async () => db.exec("COMMIT"),
      close: async () => db.close(),
    };
  }
  const { default: pg } = await import("pg");
  // results as node:sqlite returns them (COUNT is a 64-bit integer)
  const types = { getTypeParser: (oid, format) => (oid === 20 ? Number : pg.types.getTypeParser(oid, format)) };
  const client = new pg.Client({ connectionString: databaseUrl, types, application_name: "openpassword reset-account" });
  await client.connect();
  const q = (sql, p) => {
    let i = 0;
    return client.query(sql.replace(/\?/g, () => `$${++i}`), p);
  };
  return {
    get: async (sql, ...p) => (await q(sql, p)).rows[0],
    all: async (sql, ...p) => (await q(sql, p)).rows,
    run: async (sql, ...p) => q(sql, p),
    schemaVersion: async () => (await client.query("SELECT version FROM schema_version").catch(() => ({ rows: [] }))).rows[0]?.version ?? 0,
    // the write lock every OpenPassword writer takes (WRITE_LOCK in apps/web/src/server/pg-sync.ts)
    begin: async () => client.query(`BEGIN; SELECT pg_advisory_xact_lock(${0x6f707701})`),
    commit: async () => client.query("COMMIT"),
    close: async () => client.end(),
  };
}

const db = await openDatabase();
if ((await db.schemaVersion()) < 8) fail("Start the current version of OpenPassword once first, so the database is upgraded.");

const user = await db.get("SELECT * FROM users WHERE email = ? AND kind = 'person'", email);
if (!user) fail(`Nobody has the address ${email}.`);
if (user.auth_method === "sso") fail("This person signs in with single sign-on. An owner can approve a new device, or remove and invite them again.");
if (user.state === "suspended") fail("This person is suspended. Unsuspend them first.");
const account = await db.get("SELECT * FROM accounts WHERE id = ?", user.account_id);
const count = async (sql, ...p) => Number((await db.get(sql, ...p)).n);
const people = await count("SELECT COUNT(*) n FROM users WHERE account_id = ? AND id != ? AND kind = 'person'", account.id, user.id);
const everyone = await count("SELECT COUNT(*) n FROM users WHERE account_id = ? AND id != ?", account.id, user.id);
const otherOwners = await count("SELECT COUNT(*) n FROM users WHERE account_id = ? AND id != ? AND role = 'owner' AND state = 'active' AND kind = 'person'", account.id, user.id);

let heir = null;
if (user.role === "owner" && people > 0 && otherOwners === 0) {
  if (!transferTo) {
    const members = await db.all("SELECT email, name, role FROM users WHERE account_id = ? AND id != ? AND kind = 'person' AND state = 'active'", account.id, user.id);
    fail(`${email} is the only owner of “${account.name}”. Choose who owns it now with --transfer-to:\n${members.map((m) => `  ${m.email} (${m.name}, ${m.role})`).join("\n")}`);
  }
  heir = await db.get("SELECT * FROM users WHERE account_id = ? AND email = ? AND kind = 'person' AND state = 'active' AND id != ?", account.id, transferTo, user.id);
  if (!heir) fail(`${transferTo} isn't an active member of “${account.name}”.`);
} else if (transferTo) {
  fail("--transfer-to is only for the only owner of an account other people use.");
}

const wholeAccount = everyone === 0;
console.log(`${user.name} <${email}>, account “${account.name}” (${account.type})`);
console.log(wholeAccount ? "Completing the link erases the whole account: nobody else is in it." : "Completing the link erases this person's Personal vault and keys. Shared vaults and other people's data stay.");
if (heir) console.log(`${heir.name} <${heir.email}> becomes an owner now.`);
if (!yes) {
  console.log("\nNothing changed. Run again with --yes to continue.");
  await db.close();
  process.exit(0);
}

const now = Date.now();
const id = crypto.randomBytes(18).toString("base64url");
await db.begin();
if (heir) {
  await db.run("UPDATE users SET role = 'owner' WHERE id = ?", heir.id);
  const group = await db.get("SELECT id FROM groups_ WHERE account_id = ? AND name = 'Owners' AND builtin = 1", account.id);
  if (group) await db.run("INSERT INTO group_members (group_id, user_id) VALUES (?, ?) ON CONFLICT DO NOTHING", group.id, heir.id);
}
await db.run("UPDATE account_resets SET state = 'cancelled' WHERE user_id = ? AND state != 'done'", user.id);
await db.run(
  "INSERT INTO account_resets (id, user_id, state, operator, created_at, ready_at, reminded_at, url, expires_at) VALUES (?,?,'waiting',?,?,?,?,?,?)",
  id, user.id, JSON.stringify({ transferredTo: heir?.email ?? null }), now, now, now, url, now + 7 * 864e5,
);
await db.run(
  "INSERT INTO activity (id, account_id, user_id, action, target_type, target_id, details, created_at) VALUES (?,?,?,?,'user',?,?,?)",
  crypto.randomBytes(12).toString("hex"), account.id, user.id, "account_reset.scheduled", user.id, JSON.stringify({ operator: true, transferredTo: heir?.email ?? null }), now,
);
await db.commit();
await db.close();

// The same derivation as apps/web/src/server/account-reset.ts.
const token = crypto.createHmac("sha256", serverSecret).update(`account-reset:finish:${id}`).digest("base64url");
console.log(`\nSend this link to ${user.name} over a channel you trust. It works once, for 7 days, until they sign in:\n\n  ${url}/recover/reset#${id}.${token}\n`);
