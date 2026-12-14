import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { mkdtempSync, readdirSync, readFileSync, rmSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { after, test } from "node:test";
import { fileURLToPath } from "node:url";
import { HELLO_SCRIPT, helloOpen, helloSeal, helloSignature, newInstall, powershellRunner, processRunner, type HelloRunner } from "./hello.ts";
import { isWeakBackend } from "./keyring.ts";
import { findEntry, helloEnable, helloUnlock, putEntry, readUnlockFile, removeEntry, type UnlockStore } from "./unlock-keys.ts";

const FAKE = fileURLToPath(new URL("../../tests/fake-hello.mjs", import.meta.url));
const tmp = mkdtempSync(path.join(os.tmpdir(), "opw-hello-"));
after(() => rmSync(tmp, { recursive: true, force: true }));

let n = 0;
function setup(mode = "") {
  const dir = path.join(tmp, String(++n));
  const run = processRunner(process.execPath, [FAKE], { ...process.env, FAKE_HELLO_DIR: dir, FAKE_HELLO: mode });
  let file: unknown = null;
  const store: UnlockStore = { read: () => (file ? JSON.parse(JSON.stringify(file)) : null), write: (f) => (file = f) };
  return { dir, run, store, raw: () => JSON.stringify(file) };
}
const keys = (dir: string) => readdirSync(dir).filter((f) => f.endsWith(".pem"));
const ops = (dir: string) => readFileSync(path.join(dir, "log"), "utf8").trim().split("\n").map((l) => l.split(" ")[0]);
const secret = () => randomBytes(32).toString("base64");
const ORIGIN = "https://vault.example.com";

test("enable then unlock returns the key; the file holds no key and no signature", async () => {
  const { dir, run, store, raw } = setup();
  const key = secret();
  await helloEnable(store, run, ORIGIN, "u1", key);
  assert.equal(await helloUnlock(store, run, ORIGIN, "u1"), key);
  const f = readUnlockFile(store);
  assert.ok(f.install && findEntry(f, ORIGIN, "u1")?.hello);
  const signature = await helloSignature(run, "sign", f.install);
  assert.equal(signature.equals(await helloSignature(run, "sign", f.install)), true, "the signature is deterministic");
  for (const s of [key, Buffer.from(key, "base64").toString("base64url"), signature.toString("base64")]) assert.ok(!raw().includes(s));
  assert.equal(keys(dir).length, 1);
});

test("a second account reuses the credential; removing the last entry deletes it", async () => {
  const { dir, run, store } = setup();
  const [a, b] = [secret(), secret()];
  await helloEnable(store, run, ORIGIN, "u1", a);
  await helloEnable(store, run, ORIGIN, "u2", b);
  assert.deepEqual(ops(dir), ["enroll", "sign"]);
  assert.equal(await helloUnlock(store, run, ORIGIN, "u1"), a);
  assert.equal(await helloUnlock(store, run, ORIGIN, "u2"), b);
  await removeEntry(store, ORIGIN, "u1", run);
  assert.equal(await helloUnlock(store, run, ORIGIN, "u1"), null);
  assert.equal(keys(dir).length, 1, "u2 still needs it");
  await removeEntry(store, ORIGIN, "u2", run);
  assert.equal(keys(dir).length, 0);
  assert.equal(readUnlockFile(store).install, undefined);
});

test("cancelling keeps the entry and returns nothing; enabling while cancelled stores nothing", async () => {
  const ok = setup();
  await helloEnable(ok.store, ok.run, ORIGIN, "u1", secret());
  const cancel: HelloRunner = async () => ({ ok: false, status: "UserCanceled" });
  assert.equal(await helloUnlock(ok.store, cancel, ORIGIN, "u1"), null);
  assert.ok(findEntry(readUnlockFile(ok.store), ORIGIN, "u1"));

  const no = setup("cancel");
  await assert.rejects(helloEnable(no.store, no.run, ORIGIN, "u1", secret()), /cancelled/);
  assert.equal(readUnlockFile(no.store).entries.length, 0);
});

test("a reset Windows Hello, a changed entry or a moved entry turns the unlock off", async () => {
  const s = setup();
  await helloEnable(s.store, s.run, ORIGIN, "u1", secret());
  rmSync(path.join(s.dir, keys(s.dir)[0]));
  assert.equal(await helloUnlock(s.store, s.run, ORIGIN, "u1"), null);
  assert.equal(readUnlockFile(s.store).entries.length, 0);

  // a copied entry can't open as another account or server
  const m = setup();
  await helloEnable(m.store, m.run, ORIGIN, "u1", secret());
  const e = findEntry(readUnlockFile(m.store), ORIGIN, "u1")!;
  putEntry(m.store, { ...e, userId: "u2" });
  assert.equal(await helloUnlock(m.store, m.run, ORIGIN, "u2"), null);
  assert.equal(findEntry(readUnlockFile(m.store), ORIGIN, "u2"), null);
});

test("re-enabling after a reset makes a new credential and drops entries that can't open any more", async () => {
  const s = setup();
  await helloEnable(s.store, s.run, ORIGIN, "u1", secret());
  await helloEnable(s.store, s.run, ORIGIN, "u2", secret());
  rmSync(path.join(s.dir, keys(s.dir)[0]));
  const key = secret();
  await helloEnable(s.store, s.run, ORIGIN, "u2", key);
  assert.deepEqual(readUnlockFile(s.store).entries.map((e) => e.userId), ["u2"]);
  assert.equal(await helloUnlock(s.store, s.run, ORIGIN, "u2"), key);
});

test("sealing is bound to the signature, origin and account", () => {
  const sig = randomBytes(256);
  const sealed = helloSeal(sig, ORIGIN, "u1", "secret");
  assert.equal(helloOpen(sig, ORIGIN, "u1", sealed), "secret");
  assert.throws(() => helloOpen(randomBytes(256), ORIGIN, "u1", sealed));
  assert.throws(() => helloOpen(sig, "https://other.example.com", "u1", sealed));
  assert.throws(() => helloOpen(sig, ORIGIN, "u2", sealed));
  assert.throws(() => helloOpen(sig, ORIGIN, "u1", { ...sealed, tag: sealed.tag.slice(0, 8) }));
});

test("a helper that answers badly or can't start is an error, never a key", async () => {
  const bad = setup("garbage");
  assert.equal((await bad.run({ op: "check" })).ok, false);
  assert.equal((await processRunner("/nonexistent/helper", [])({ op: "check" })).ok, false);
  const short: HelloRunner = async () => ({ ok: true, signature: Buffer.from("short").toString("base64") });
  await assert.rejects(helloSignature(short, "sign", newInstall()));
});

test("the PowerShell helper takes its request from stdin only: the script is a constant", () => {
  assert.match(HELLO_SCRIPT, /\[Console\]::In\.ReadToEnd\(\) \| ConvertFrom-Json/);
  assert.doesNotMatch(HELLO_SCRIPT, /\$\{|Invoke-Expression|\biex\b|\$args\b/);
});

// Windows CI: the real script in the real PowerShell (no prompt: only asks whether Hello is set up)
test("Windows: the helper script runs and answers", { skip: process.platform !== "win32" }, async () => {
  const r = await powershellRunner()({ op: "check" });
  assert.equal(r.ok, true, r.message);
  assert.equal(typeof r.supported, "boolean");
});

test("Linux without a keyring is weak storage", () => {
  for (const b of ["basic_text", "unknown", "", null]) assert.equal(isWeakBackend("linux", b), true);
  for (const b of ["gnome_libsecret", "kwallet5", "kwallet6"]) assert.equal(isWeakBackend("linux", b), false);
  assert.equal(isWeakBackend("darwin", null), false);
});
