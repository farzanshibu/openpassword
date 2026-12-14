/**
 * When the server ends this device's session for good, what the desktop app keeps for the account goes:
 *  - "Remove this device" on another device (session_revoked, reason device_removed, wipe) — noticed by the main
 *    process's session check even while the app sits locked;
 *  - the Secret Key replaced on another device (secret_key_changed) — noticed when Touch ID unlock is tried.
 * In both cases: Touch ID unlock (unlock-keys.json) and the macOS AutoFill index are deleted.
 */
import assert from "node:assert/strict";
import { existsSync, mkdtempSync, readFileSync } from "node:fs";
import path from "node:path";
import { test } from "node:test";
import type { ElectronApplication, Page } from "playwright";
import { ApiClient, generateSecretKey, login, passwordMaterial, rewrapSymKey, srpAuthenticate } from "../../../packages/core/src/index.ts";
import { SERVER, TEST_TMP, createAccount, hook, launch, sleep, windowMatching, type TestAccount } from "./fixtures.ts";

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

const touchIdEntries = (userData: string) => {
  const f = path.join(userData, "unlock-keys.json");
  return existsSync(f) ? (JSON.parse(readFileSync(f, "utf8")).entries as unknown[]).length : 0;
};

/** Signs in, turns on Touch ID unlock and AutoFill. */
async function setUp(a: TestAccount) {
  const shared = path.join(mkdtempSync(path.join(TEST_TMP, "opw-revoke-")), "group");
  const { app, userData } = await launch({ env: { OPENPASSWORD_DESKTOP_TEST_AUTOFILL_DIR: shared } });
  const setup = await windowMatching(app, (u) => u.endsWith("/renderer/setup.html"));
  await setup.fill("#server", SERVER);
  await setup.click("#server-go");
  const main = await windowMatching(app, (u) => u.startsWith(SERVER));
  await main.waitForURL(/\/signin/, { timeout: 60_000 });
  await main.fill("input[type=email]", a.email);
  await main.fill("input[placeholder^=K2]", a.secretKey);
  await main.fill("input[autocomplete=current-password]", a.password);
  await main.click("button[type=submit]");
  await until(() => hook<{ phase: string }>(app, "vaultState"), (s) => s.phase === "unlocked", 60_000);
  await hook(app, "openSettings");
  await main.locator('button[role=switch][aria-label="Unlock with Touch ID"]').click();
  await until(() => touchIdEntries(userData), (n) => n === 1);
  if (process.platform === "darwin") {
    await main.locator('button[role=switch][aria-label="AutoFill in other apps"]').click();
    await until(() => existsSync(path.join(shared, "autofill-v1.json")), Boolean);
  }
  await main.keyboard.press("Escape");
  return { app, userData, shared, main };
}

async function otherDevice(a: TestAccount, secretKey = a.secretKey) {
  const api = new ApiClient({ baseUrl: SERVER });
  await login(api, { email: a.email, secretKey, password: a.password }, "desktop test other device");
  return api;
}

test("this device removed elsewhere: Touch ID unlock and AutoFill are deleted, even while locked", async () => {
  const a = await createAccount();
  let app: ElectronApplication | undefined;
  try {
    const s = await setUp(a);
    app = s.app;
    await hook(app, "lockNow", "tray");
    const api = await otherDevice(a);
    const sessions = await api.sessions();
    const desktop = sessions.filter((x) => !x.current && x.deviceName !== "desktop test script").sort((x, y) => y.lastSeenAt - x.lastSeenAt)[0];
    assert.ok(desktop, JSON.stringify(sessions));
    await api.revokeSession(desktop.id, true); // "Remove this device"
    const reason = await hook<string | null>(app, "checkSession");
    assert.equal(reason, "device_removed");
    assert.equal(touchIdEntries(s.userData), 0, "Touch ID unlock deleted");
    assert.equal(existsSync(path.join(s.shared, "autofill-v1.json")), false, "AutoFill index deleted");
  } finally {
    await app?.close();
  }
});

test("Secret Key replaced elsewhere: trying Touch ID deletes Touch ID unlock and AutoFill, and says why", async () => {
  const a = await createAccount();
  let app: ElectronApplication | undefined;
  let main: Page;
  try {
    const s = await setUp(a);
    app = s.app;
    main = s.main;
    await hook(app, "lockNow", "tray");
    await until(() => hook<{ phase: string }>(app!, "vaultState"), (x) => x.phase === "locked");
    // another device replaces the Secret Key (account key unchanged; all other sessions end: secret_key_changed)
    const api = await otherDevice(a);
    const newKey = generateSecretKey();
    const proof = await srpAuthenticate(api, { email: a.email, secretKey: a.secretKey, password: a.password });
    const fresh = await passwordMaterial(a.email, a.password, newKey);
    const me = await api.me();
    const encSymKey = await rewrapSymKey(proof.encKey, fresh.encKey, me.keyset);
    await api.regenerateSecretKey({ proof: proof.proof, salt: fresh.salt, iterations: fresh.iterations, verifier: fresh.verifier, encSymKey });
    // Touch ID unlock (the test build approves the prompt): the server says the session ended, and why
    const bio = main.getByRole("button", { name: "Unlock with Touch ID" });
    await bio.waitFor();
    await bio.click();
    await main.waitForFunction(() => /Secret Key was replaced/.test(document.body.innerText), null, { timeout: 15_000 });
    assert.equal((await hook<{ phase: string }>(app, "vaultState")).phase !== "unlocked", true);
    await until(() => touchIdEntries(s.userData), (n) => n === 0, 5_000);
    if (process.platform === "darwin") await until(() => existsSync(path.join(s.shared, "autofill-v1.json")), (e) => !e, 5_000);
  } finally {
    await app?.close();
  }
});
