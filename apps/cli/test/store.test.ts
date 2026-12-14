import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { test } from "node:test";
import { generateAesKey, toB64Url, utf8 } from "@openpassword/core";

// isolated config dir, no keychain (set before the modules read them)
const dir = fs.mkdtempSync(path.join(os.tmpdir(), "opw-cli-unit-"));
process.env.OPENPASSWORD_CONFIG_DIR = dir;
process.env.OPENPASSWORD_KEYCHAIN = "0";

const store = await import("../src/store.ts");
const { parseServiceToken } = await import("../src/session.ts");
const { toCliError } = await import("../src/errors.ts");
const { writeOutputFile, parseFileMode } = await import("../src/files.ts");

test("session secret: seal/open round trip, bound to the session id; wrong secret fails", async () => {
  const s = { userId: "u1", id: "sess1" };
  const secret = store.newSessionSecret();
  assert.match(secret, /^[A-Za-z0-9_-]{43}$/);
  const file = { v: 1 as const, ...s, createdAt: Date.now(), lastUsedAt: Date.now(), idleMs: 60_000, maxMs: 3_600_000, store: "env" as const, unlocked: await store.sealSession(secret, s, { symKey: "AAAA", token: "tok" }), lockedToken: null, offline: false };
  assert.deepEqual(await store.openSession(secret, file), { symKey: "AAAA", token: "tok" });
  await assert.rejects(store.openSession(store.newSessionSecret(), file));
  await assert.rejects(store.openSession(secret, { ...file, id: "other" }), "bound to its id");
  await assert.rejects(store.openSession("not-a-secret", file));
  assert.ok(!JSON.stringify(file).includes("tok"));
});

test("locked token: encrypted with the account key", async () => {
  const k = await generateAesKey();
  const blob = await store.sealToken(k, "u1", "server-token");
  assert.equal(await store.openToken(k, "u1", blob), "server-token");
  await assert.rejects(store.openToken(k, "u2", blob));
  await assert.rejects(store.openToken(await generateAesKey(), "u1", blob));
});

test("session expiry: idle and maximum age", () => {
  const now = Date.now();
  const base = { v: 1 as const, userId: "u", id: "i", store: "env" as const, unlocked: null, lockedToken: null, offline: false, idleMs: 10_000, maxMs: 100_000 };
  assert.equal(store.sessionExpiry({ ...base, createdAt: now - 5_000, lastUsedAt: now - 5_000 }, now), null);
  assert.equal(store.sessionExpiry({ ...base, createdAt: now - 50_000, lastUsedAt: now - 11_000 }, now), "idle");
  assert.equal(store.sessionExpiry({ ...base, createdAt: now - 101_000, lastUsedAt: now }, now), "max");
});

const acct = (over: Partial<import("../src/store.ts").AccountEntry>): import("../src/store.ts").AccountEntry => ({
  shorthand: "a",
  server: "https://vault.example.com",
  email: "a@example.com",
  userId: "u-a",
  userName: "A",
  accountId: "acc",
  accountName: "Acme",
  secretKeyStore: "file",
  sessionStore: "env",
  kdf: { salt: "", iterations: 1 },
  keyset: { publicKey: { kty: "AKP", alg: "X-Wing", pub: "" }, encPrivateKey: { iv: "", ct: "" }, encSymKey: { iv: "", ct: "" } },
  addedAt: 0,
  lastSigninAt: 0,
  ...over,
});

test("pickAccount: --account by shorthand/email/id/name/host, else the latest; unknown is exit 3", () => {
  const cfg = { version: 1 as const, accounts: [acct({}), acct({ shorthand: "work", email: "w@corp.test", userId: "u-w", accountName: "Corp", server: "https://pw.corp.test" })], latest: "u-w" };
  assert.equal(store.pickAccount(cfg, undefined)!.shorthand, "work");
  assert.equal(store.pickAccount(cfg, "a")!.userId, "u-a");
  assert.equal(store.pickAccount(cfg, "W@Corp.test")!.shorthand, "work");
  assert.equal(store.pickAccount(cfg, "u-a")!.shorthand, "a");
  assert.equal(store.pickAccount(cfg, "corp")!.shorthand, "work");
  assert.equal(store.pickAccount(cfg, "pw.corp.test")!.shorthand, "work");
  assert.throws(() => store.pickAccount(cfg, "nobody"), (e: unknown) => toCliError(e)?.exitCode === 3);
  process.env.OPENPASSWORD_ACCOUNT = "a";
  assert.equal(store.pickAccount(cfg, undefined)!.shorthand, "a");
  delete process.env.OPENPASSWORD_ACCOUNT;
  assert.equal(store.pickAccount({ version: 1, accounts: [], latest: null }, undefined), null);
});

test("shorthands are unique and safe for variable names", () => {
  const cfg = { version: 1 as const, accounts: [acct({ shorthand: "alice", userId: "u1" })], latest: null };
  assert.equal(store.uniqueShorthand(cfg, "alice@x.test", "u2"), "alice2");
  assert.equal(store.uniqueShorthand(cfg, "alice@x.test", "u1"), "alice");
  assert.equal(store.uniqueShorthand(cfg, "j.doe+tag@x.test", "u3"), "j_doe_tag");
  assert.throws(() => store.uniqueShorthand(cfg, "x@x.test", "u3", "bad-name"), (e: unknown) => toCliError(e)?.exitCode === 2);
  assert.throws(() => store.uniqueShorthand(cfg, "x@x.test", "u3", "alice"), (e: unknown) => toCliError(e)?.exitCode === 2);
  assert.equal(store.sessionEnvVar({ shorthand: "alice2" }), "OPENPASSWORD_SESSION_alice2");
});

test("config, session and copy files are written 0600 in a 0700 directory, atomically", () => {
  store.saveConfig({ version: 1, accounts: [acct({})], latest: "u-a" });
  assert.equal(store.loadConfig().accounts[0].shorthand, "a");
  if (process.platform !== "win32") {
    assert.equal(fs.statSync(path.join(dir, "config.json")).mode & 0o777, 0o600);
    assert.equal(fs.statSync(dir).mode & 0o777, 0o700);
  }
  assert.deepEqual(fs.readdirSync(dir).filter((f) => f.endsWith(".tmp")), []);
  const cfg = store.loadConfig();
  store.forgetAccount(cfg, cfg.accounts[0]);
  assert.deepEqual(cfg.accounts, []);
});

test("output files: no overwrite without force, explicit modes", () => {
  const f = path.join(dir, "out.txt");
  assert.equal(writeOutputFile(f, "one"), true);
  assert.equal(writeOutputFile(f, "two"), false);
  assert.equal(fs.readFileSync(f, "utf8"), "one");
  assert.equal(writeOutputFile(f, "two", { force: true, mode: 0o640 }), true);
  if (process.platform !== "win32") assert.equal(fs.statSync(f).mode & 0o777, 0o640);
  assert.equal(parseFileMode("0644"), 0o644);
  assert.equal(parseFileMode(undefined), 0o600);
  assert.throws(() => parseFileMode("rw-r--r--"));
});

test("service account tokens (the format the admin console creates)", () => {
  const body = { v: 1, url: "https://vault.example.com", email: "svc-x@service.openpassword.local", secretKey: "K2-AAAAAA-AAAAAA-AAAAA-AAAAA-AAAAA-AAAAA", password: "p" };
  const token = "opw_sa_" + toB64Url(utf8(JSON.stringify(body)));
  assert.deepEqual(parseServiceToken(token), body);
  for (const bad of ["", "opw_sa_", "opw_sa_!!!", "xx_" + token, "opw_sa_" + toB64Url(utf8('{"v":2}'))]) {
    assert.throws(() => parseServiceToken(bad), (e: unknown) => toCliError(e)?.exitCode === 3, bad);
  }
});

test.after(() => fs.rmSync(dir, { recursive: true, force: true }));
