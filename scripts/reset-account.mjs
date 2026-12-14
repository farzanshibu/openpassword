#!/usr/bin/env node
/**
 * For the server operator: let someone who lost every way in start over, in the cases self-service refuses (the only
 * owner of a shared account, a member of a team account, an account with service accounts). See
 * docs/account-security.md. Nothing is erased by this command: it prints a one-time link, and the person (who chooses
 * a new password there) completes it. Only that person's own data is erased, never anyone else's.
 *
 *   node scripts/reset-account.mjs <email> [--transfer-to <email>] [--data-dir <dir>] [--url <server URL>] [--yes]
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
const dbPath = path.join(dataDir, DB_FILE);
const secretPath = path.join(dataDir, "server.secret");
if (!fs.existsSync(dbPath) || !fs.existsSync(secretPath)) fail(`No OpenPassword data in ${dataDir} (set OPENPASSWORD_DATA_DIR or --data-dir).`);

const db = new DatabaseSync(dbPath, { timeout: 10_000 });
db.exec("PRAGMA foreign_keys = ON");
if (db.prepare("PRAGMA user_version").get().user_version < 8) fail("Start the current version of OpenPassword once first, so the database is upgraded.");

const user = db.prepare("SELECT * FROM users WHERE email = ? AND kind = 'person'").get(email);
if (!user) fail(`Nobody has the address ${email}.`);
if (user.auth_method === "sso") fail("This person signs in with single sign-on. An owner can approve a new device, or remove and invite them again.");
if (user.state === "suspended") fail("This person is suspended. Unsuspend them first.");
const account = db.prepare("SELECT * FROM accounts WHERE id = ?").get(user.account_id);
const count = (sql, ...p) => db.prepare(sql).get(...p).n;
const people = count("SELECT COUNT(*) n FROM users WHERE account_id = ? AND id != ? AND kind = 'person'", account.id, user.id);
const everyone = count("SELECT COUNT(*) n FROM users WHERE account_id = ? AND id != ?", account.id, user.id);
const otherOwners = count("SELECT COUNT(*) n FROM users WHERE account_id = ? AND id != ? AND role = 'owner' AND state = 'active' AND kind = 'person'", account.id, user.id);

let heir = null;
if (user.role === "owner" && people > 0 && otherOwners === 0) {
  if (!transferTo) {
    const members = db.prepare("SELECT email, name, role FROM users WHERE account_id = ? AND id != ? AND kind = 'person' AND state = 'active'").all(account.id, user.id);
    fail(`${email} is the only owner of “${account.name}”. Choose who owns it now with --transfer-to:\n${members.map((m) => `  ${m.email} (${m.name}, ${m.role})`).join("\n")}`);
  }
  heir = db.prepare("SELECT * FROM users WHERE account_id = ? AND email = ? AND kind = 'person' AND state = 'active' AND id != ?").get(account.id, transferTo, user.id);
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
  process.exit(0);
}

const now = Date.now();
const id = crypto.randomBytes(18).toString("base64url");
db.exec("BEGIN IMMEDIATE");
if (heir) {
  db.prepare("UPDATE users SET role = 'owner' WHERE id = ?").run(heir.id);
  const group = db.prepare("SELECT id FROM groups_ WHERE account_id = ? AND name = 'Owners' AND builtin = 1").get(account.id);
  if (group) db.prepare("INSERT OR IGNORE INTO group_members (group_id, user_id) VALUES (?, ?)").run(group.id, heir.id);
}
db.prepare("UPDATE account_resets SET state = 'cancelled' WHERE user_id = ? AND state != 'done'").run(user.id);
db.prepare("INSERT INTO account_resets (id, user_id, state, operator, created_at, ready_at, reminded_at, url, expires_at) VALUES (?,?,'waiting',?,?,?,?,?,?)").run(
  id, user.id, JSON.stringify({ transferredTo: heir?.email ?? null }), now, now, now, url, now + 7 * 864e5,
);
db.prepare("INSERT INTO activity (id, account_id, user_id, action, target_type, target_id, details, created_at) VALUES (?,?,?,?,'user',?,?,?)").run(
  crypto.randomBytes(12).toString("hex"), account.id, user.id, "account_reset.scheduled", user.id, JSON.stringify({ operator: true, transferredTo: heir?.email ?? null }), now,
);
db.exec("COMMIT");

// The same derivation as apps/web/src/server/account-reset.ts.
const token = crypto.createHmac("sha256", fs.readFileSync(secretPath)).update(`account-reset:finish:${id}`).digest("base64url");
console.log(`\nSend this link to ${user.name} over a channel you trust. It works once, for 7 days, until they sign in:\n\n  ${url}/recover/reset#${id}.${token}\n`);
