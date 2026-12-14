/**
 * Travel Mode: the moment it's turned on, vaults not marked "safe for travel" disappear from everything the desktop
 * app offers — Quick Access, the SSH agent and the macOS AutoFill index — and the website-logo cache is dropped,
 * without waiting for the next sync.
 */
import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { existsSync, mkdtempSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { after, before, test } from "node:test";
import type { ElectronApplication, Page } from "playwright";
import { ApiClient, KeyRing, applySync, encryptItem, generateEd25519, login, newItem, newVaultRecord, newWebsite } from "../../../packages/core/src/index.ts";
import { APP_DIR, SERVER, TEST_TMP, createAccount, hook, launch, sleep, windowMatching, type TestAccount } from "./fixtures.ts";

const has = (cmd: string) => spawnSync("/bin/sh", ["-c", `command -v ${cmd}`]).status === 0;
let a: TestAccount;
let app: ElectronApplication;
let main: Page;
let qa: Page;
let sock: string;
let shared: string;
let swift = "";

async function until<T>(fn: () => T | Promise<T>, ok: (v: T) => boolean, timeout = 30_000): Promise<T> {
  const end = Date.now() + timeout;
  let v = await fn();
  while (!ok(v) && Date.now() < end) {
    await sleep(200);
    v = await fn();
  }
  if (!ok(v)) throw new Error(`timed out (last: ${JSON.stringify(v)})`);
  return v;
}

const keysListed = () => spawnSync("ssh-add", ["-L"], { env: { ...process.env, SSH_AUTH_SOCK: sock }, encoding: "utf8" }).stdout;
const indexTitles = (): string[] => JSON.parse(execFileSync(swift, ["e2e", shared, "travel.example"], { input: `${a.password}\n` }).toString()).logins.map((l: { title: string }) => l.title);
async function qaTitles(text: string): Promise<string[]> {
  await qa.fill("#q", "");
  await qa.fill("#q", text);
  await sleep(400);
  return qa.$$eval("#list li .title", (els) => els.map((e) => e.textContent ?? ""));
}

before(async () => {
  a = await createAccount();
  // a "Work" vault that isn't safe for travel, and the Personal vault that is
  const api = new ApiClient({ baseUrl: SERVER });
  const r = await login(api, { email: a.email, secretKey: a.secretKey, password: a.password }, "desktop test script");
  await applySync(new KeyRing(r.keys), await api.sync(), {}, true);
  const work = await newVaultRecord({ name: "Work", description: "", icon: "briefcase", color: "#f76b15" }, "shared", r.keys.publicKey);
  await api.createVault(work.record);
  const workLogin = newItem("LOGIN", work.record.id, a.userId);
  workLogin.title = "Work Portal";
  workLogin.sections[0].fields.find((f) => f.purpose === "USERNAME")!.value = "me@work.test";
  workLogin.sections[0].fields.find((f) => f.purpose === "PASSWORD")!.value = "Work-Secret-3";
  workLogin.websites = [newWebsite("https://portal.work.test")];
  const workKey = newItem("SSH_KEY", work.record.id, a.userId);
  workKey.title = "Work key";
  workKey.sections[0].fields.find((f) => f.type === "sshKey")!.value = (await generateEd25519("work@opw")).privateKey;
  for (const it of [workLogin, workKey]) {
    const { enc, state, trashedAt } = await encryptItem(work.key, it);
    await api.putItem(it.id, { vaultId: work.record.id, enc, state, trashedAt, baseVersion: 0 });
  }
  await api.updateVault(a.vaultId, { travelSafe: true });
  await api.signout().catch(() => {});

  sock = path.join(mkdtempSync(path.join(os.tmpdir(), "opw-")), "agent.sock");
  shared = path.join(mkdtempSync(path.join(TEST_TMP, "opw-travel-")), "group");
  ({ app } = await launch({ env: { OPENPASSWORD_DESKTOP_TEST_SSH_SOCKET: sock, OPENPASSWORD_DESKTOP_TEST_SSH_APPROVAL: "approve", OPENPASSWORD_DESKTOP_TEST_AUTOFILL_DIR: shared } }));
  const setup = await windowMatching(app, (u) => u.endsWith("/renderer/setup.html"));
  await setup.fill("#server", SERVER);
  await setup.click("#server-go");
  main = await windowMatching(app, (u) => u.startsWith(SERVER));
  await main.waitForURL(/\/signin/, { timeout: 60_000 });
  await main.fill("input[type=email]", a.email);
  await main.fill("input[placeholder^=K2]", a.secretKey);
  await main.fill("input[autocomplete=current-password]", a.password);
  await main.click("button[type=submit]");
  await until(() => hook<{ phase: string }>(app, "vaultState"), (s) => s.phase === "unlocked", 60_000);
  await hook(app, "showQuickAccess");
  qa = await windowMatching(app, (u) => u.endsWith("/renderer/quick-access.html"));
});
after(() => app?.close());

test("before Travel Mode: the Work vault is everywhere", async () => {
  assert.ok((await qaTitles("work")).includes("Work Portal"));
  await until(() => hook<number>(app, "iconCacheSize"), (n) => n > 0, 15_000); // logos looked up (found or not)
  if (has("ssh-add")) {
    await hook(app, "showSettingsWindow");
    const prefs = await windowMatching(app, (u) => u.endsWith("/renderer/settings.html"));
    await prefs.click("#sshAgent");
    await prefs.waitForFunction(() => /Running at/.test(document.getElementById("ssh-status")!.textContent ?? ""));
    assert.match(keysListed(), /Work key/);
  }
  if (process.platform === "darwin") {
    await hook(app, "openSettings");
    await main.locator('button[role=switch][aria-label="AutoFill in other apps"]').click();
    await until(() => existsSync(path.join(shared, "autofill-v1.json")), Boolean);
    swift = path.join(path.dirname(shared), "autofill-e2e");
    const native = path.join(APP_DIR, "native/macos");
    execFileSync("xcrun", ["swiftc", "-O", "-o", swift, ...["Crypto.swift", "Passkeys.swift", "TOTP.swift", "Store.swift"].map((f) => path.join(native, "AutoFill", f)), path.join(native, "tests/main.swift")]);
    assert.ok(indexTitles().includes("Work Portal"));
  }
});

test("Travel Mode on: hidden right away in Quick Access, the SSH agent and AutoFill; logo cache cleared", async () => {
  await hook(app, "openSettings");
  const toggle = main.locator('button[role=switch][aria-label="Travel Mode"]');
  await toggle.waitFor();
  const t0 = Date.now();
  await toggle.click();
  await until(() => hook<{ travelMode?: boolean }>(app, "vaultState"), (s) => s.travelMode === true, 10_000);
  assert.equal(await hook<number>(app, "iconCacheSize"), 0, "logo cache dropped");
  assert.ok(!(await qaTitles("work")).includes("Work Portal"), "gone from Quick Access");
  assert.ok((await qaTitles("acme")).includes("Acme Corp"), "travel-safe items stay");
  if (has("ssh-add")) await until(() => keysListed(), (s) => !/Work key/.test(s), 5_000);
  if (swift) await until(() => indexTitles(), (t) => !t.includes("Work Portal") && t.includes("Acme Corp"), 5_000);
  assert.ok(Date.now() - t0 < 15_000, `took ${Date.now() - t0} ms`);
});
