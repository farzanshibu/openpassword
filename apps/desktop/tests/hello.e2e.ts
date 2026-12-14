/**
 * The Windows Hello flow through the real app with a fake helper (tests/fake-hello.mjs) standing in for Windows:
 * turn it on, unlock with it, cancel it, sign out. Runs on any platform; same server settings as desktop.e2e.ts.
 */
import assert from "node:assert/strict";
import { existsSync, mkdtempSync, readFileSync, readdirSync, writeFileSync } from "node:fs";
import path from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { SERVER, TEST_TMP, createAccount, hook, launch, sleep, windowMatching } from "./fixtures.ts";

const FAKE = fileURLToPath(new URL("./fake-hello.mjs", import.meta.url));

test("Windows Hello unlock: on, unlock, cancel, sign out", async () => {
  const dir = mkdtempSync(path.join(TEST_TMP, "opw-hello-"));
  const a = await createAccount();
  const { app, userData } = await launch({ env: { OPENPASSWORD_DESKTOP_TEST_HELLO: FAKE, FAKE_HELLO_DIR: dir } });
  const entries = () => (JSON.parse(readFileSync(path.join(userData, "unlock-keys.json"), "utf8")) as { entries: { userId: string; hello?: object; data?: string }[] }).entries;
  const keys = () => readdirSync(dir).filter((f) => f.endsWith(".pem"));
  const phase = async (want: string) => {
    for (const end = Date.now() + 60_000; Date.now() < end; await sleep(200)) if ((await hook<{ phase: string }>(app, "vaultState")).phase === want) return;
    assert.fail(`never became ${want}`);
  };
  try {
    const setup = await windowMatching(app, (u) => u.endsWith("/renderer/setup.html"));
    await setup.fill("#server", SERVER);
    await setup.click("#server-go");
    const main = await windowMatching(app, (u) => u.startsWith(SERVER));
    await main.waitForURL(/\/signin/, { timeout: 60_000 });
    await main.fill("input[type=email]", a.email);
    await main.fill("input[placeholder^=K2]", a.secretKey);
    await main.fill("input[autocomplete=current-password]", a.password);
    await main.click("button[type=submit]");
    await phase("unlocked");

    await hook(app, "openSettings");
    const toggle = main.locator('button[role=switch][aria-label="Unlock with Windows Hello"]');
    await toggle.click();
    await main.waitForFunction(() => document.querySelector('button[role=switch][aria-label="Unlock with Windows Hello"]')?.getAttribute("aria-checked") === "true");
    assert.equal(entries().length, 1);
    assert.ok(entries()[0].hello && !entries()[0].data, "a Hello entry, nothing kept with safeStorage");
    assert.equal(keys().length, 1);
    await main.keyboard.press("Escape");

    // a cancelled prompt leaves it locked
    writeFileSync(path.join(dir, "mode"), "cancel");
    await hook(app, "lockNow", "menu");
    await phase("locked");
    const button = main.getByRole("button", { name: "Unlock with Windows Hello" });
    await button.waitFor();
    await button.click();
    await sleep(1500);
    assert.equal((await hook<{ phase: string }>(app, "vaultState")).phase, "locked");
    assert.equal(entries().length, 1);

    // Quick Access offers it too
    await hook(app, "showQuickAccess");
    const qa = await windowMatching(app, (u) => u.endsWith("/renderer/quick-access.html"));
    await qa.getByRole("button", { name: "Unlock with Windows Hello" }).waitFor();
    writeFileSync(path.join(dir, "mode"), "");
    await qa.getByRole("button", { name: "Unlock with Windows Hello" }).click();
    await phase("unlocked");
    // the helper never gets anything on its command line
    for (const line of readFileSync(path.join(dir, "log"), "utf8").trim().split("\n")) assert.equal(line.split(" ")[1], "2", line);

    await main.getByRole("button", { name: /Desk Tester|Desktop Test/ }).first().click();
    await main.getByText("Sign Out", { exact: true }).first().click();
    await main.getByRole("dialog").getByRole("button", { name: "Sign Out" }).click();
    await phase("signedOut");
    for (let i = 0; i < 50 && keys().length; i++) await sleep(200);
    assert.equal(entries().length, 0, "signing out turns it off");
    assert.equal(keys().length, 0, "and deletes the Hello credential");
    assert.ok(existsSync(path.join(userData, "desktop-settings.json")));
  } finally {
    await app.close();
  }
});
