/**
 * Offline: the web app's service worker and the device's offline copy, inside the desktop app.
 *
 * Needs a production build of the web app (the service worker is only registered in production):
 *   OPENPASSWORD_TEST_STANDALONE  path to <standalone build>/apps/web/server.js (with .next/static and public copied in)
 *   OPENPASSWORD_TEST_SERVER      the origin it will listen on, e.g. http://127.0.0.1:3425 (port taken from it)
 * The test starts the server with a fresh data folder, then stops it to check the app opens and unlocks without it.
 */
import assert from "node:assert/strict";
import { spawn, type ChildProcess } from "node:child_process";
import { mkdtempSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { after, before, test } from "node:test";
import type { ElectronApplication, Page } from "playwright";
import { SERVER, TEST_TMP, createAccount, hook, launch, sleep, windowMatching, type TestAccount } from "./fixtures.ts";

const STANDALONE = process.env.OPENPASSWORD_TEST_STANDALONE ?? "";
const SHOTS = process.env.OPENPASSWORD_TEST_SHOTS ?? "";
const shot = async (p: Page, name: string) => SHOTS && (await p.screenshot({ path: path.join(SHOTS, `${name}.png`) }));
const dataDir = mkdtempSync(path.join(TEST_TMP, "opw-offline-server-"));
process.env.OPENPASSWORD_TEST_OUTBOX = path.join(dataDir, "outbox");
let server: ChildProcess | null = null;

async function startServer() {
  const port = new URL(SERVER).port;
  server = spawn(process.execPath, [STANDALONE], {
    cwd: path.dirname(STANDALONE),
    env: { ...process.env, PORT: port, HOSTNAME: new URL(SERVER).hostname, OPENPASSWORD_DATA_DIR: dataDir, NODE_ENV: "production" },
    stdio: "ignore",
  });
  for (let i = 0; i < 100; i++) {
    try {
      if ((await fetch(`${SERVER}/api/health`)).ok) return;
    } catch {
      /* starting */
    }
    await sleep(200);
  }
  throw new Error("server didn't start");
}

async function stopServer() {
  if (!server) return;
  const s = server;
  server = null;
  await new Promise<void>((r) => {
    s.once("exit", () => r());
    s.kill();
  });
}

async function phase(app: ElectronApplication) {
  return (await hook<{ phase: string; offline: boolean }>(app, "vaultState"));
}

async function waitFor<T>(fn: () => Promise<T>, ok: (v: T) => boolean, timeout = 30_000): Promise<T> {
  const end = Date.now() + timeout;
  let v = await fn();
  while (!ok(v) && Date.now() < end) {
    await sleep(250);
    v = await fn();
  }
  if (!ok(v)) throw new Error(`timed out (last: ${JSON.stringify(v)})`);
  return v;
}

let a: TestAccount;
let userData = "";

const skip = STANDALONE ? false : "needs a production build: set OPENPASSWORD_TEST_STANDALONE";

before(async () => {
  if (skip) return;
  await startServer();
  a = await createAccount();
});
after(stopServer);

test("online first: sign in, the service worker caches the app, an offline copy is saved, Touch ID turned on", { skip }, async () => {
  const l = await launch();
  userData = l.userData;
  const { app } = l;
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
    await waitFor(() => phase(app), (s) => s.phase === "unlocked", 60_000);
    // the service worker controls the page and has the app shell cached
    await waitFor(
      () => main.evaluate(async () => ({ controlled: !!navigator.serviceWorker.controller, app: !!(await caches.match("/app")) })),
      (v) => v.controlled && v.app,
      30_000,
    ).catch(async () => {
      await main.reload(); // first visit: the worker takes control from the next load
      return waitFor(() => main.evaluate(async () => ({ controlled: !!navigator.serviceWorker.controller, app: !!(await caches.match("/app")) })), (v) => v.controlled && v.app, 30_000);
    });
    // …and every script/stylesheet the cached /app page needs (cached in the background after the page loads)
    await waitFor(
      () =>
        main.evaluate(async () => {
          const shell = await caches.match("/app");
          if (!shell) return false;
          const urls = [...new Set((await shell.text()).match(/\/_next\/static\/[^"'\s)\\<>]+/g) ?? [])];
          const missing = (await Promise.all(urls.map(async (u) => ((await caches.match(u)) ? null : u)))).filter(Boolean);
          return urls.length > 0 && missing.length === 0;
        }),
      Boolean,
      60_000,
    );
    await waitFor(() => phase(app), (s) => s.phase === "unlocked" || s.phase === "locked", 30_000);
    if ((await phase(app)).phase === "locked") {
      await main.fill("input[aria-label=Password]", a.password);
      await main.click("button[type=submit]");
      await waitFor(() => phase(app), (s) => s.phase === "unlocked", 60_000);
    }
    // the offline copy (ciphertext) is in IndexedDB
    await waitFor(
      () =>
        main.evaluate(
          () =>
            new Promise<number>((resolve) => {
              const r = indexedDB.open("opw-offline");
              r.onsuccess = () => {
                try {
                  const c = r.result.transaction("copies").objectStore("copies").count();
                  c.onsuccess = () => resolve(c.result);
                  c.onerror = () => resolve(0);
                } catch {
                  resolve(0);
                }
              };
              r.onerror = () => resolve(0);
            }),
        ),
      (n) => n > 0,
    );
    await hook(app, "openSettings");
    await main.locator('button[role=switch][aria-label="Unlock with Touch ID"]').click();
    await main.waitForFunction(() => document.querySelector('button[role=switch][aria-label="Unlock with Touch ID"]')?.getAttribute("aria-checked") === "true");
  } finally {
    await app.close();
  }
});

test("server stopped: the app still opens (service worker) and unlocks the offline copy with Touch ID and with the password", { skip }, async () => {
  await stopServer();
  const { app } = await launch({ userData });
  try {
    const main = await windowMatching(app, (u) => u.startsWith(SERVER));
    // the lock screen asks for Touch ID by itself when the app starts locked (approved by the test bypass);
    // click the button in case the window didn't have focus
    await waitFor(() => phase(app), (s) => s.phase === "locked" || s.phase === "unlocked", 30_000);
    if ((await phase(app)).phase === "locked") {
      const bio = main.getByRole("button", { name: "Unlock with Touch ID" });
      await bio.waitFor({ timeout: 30_000 }).catch(() => {});
      await shot(main, "offline-locked");
      if ((await phase(app)).phase === "locked") await bio.click().catch(() => {});
    }
    const st = await waitFor(() => phase(app), (s) => s.phase === "unlocked", 30_000);
    assert.equal(st.offline, true, "unlocked from the device's offline copy");
    await main.getByText("Acme Corp").first().waitFor();
    await shot(main, "offline-unlocked");

    // Quick Access works offline too, read-only
    await hook(app, "showQuickAccess");
    const qa = await windowMatching(app, (u) => u.endsWith("/renderer/quick-access.html"));
    await qa.fill("#q", "acme");
    await qa.waitForFunction(() => document.querySelector("#list li.sel .title")?.textContent === "Acme Corp");
    await qa.keyboard.press("ControlOrMeta+n");
    await qa.fill("#new-title", "Offline");
    await qa.click("#new-save");
    await qa.waitForFunction(() => /offline/i.test(document.getElementById("status")!.textContent ?? ""));
    await qa.keyboard.press("Escape");
    await hook(app, "hideQuickAccess");

  } finally {
    await app.close();
  }
  // and with the password (Touch ID cancelled)
  const again = await launch({ userData, env: { OPENPASSWORD_DESKTOP_TEST_BIOMETRICS: "deny" } });
  try {
    const main = await windowMatching(again.app, (u) => u.startsWith(SERVER));
    await main.getByRole("button", { name: "Unlock with Touch ID" }).waitFor({ timeout: 30_000 });
    await sleep(500);
    await main.fill("input[aria-label=Password]", a.password);
    await main.click("button[type=submit]");
    const st2 = await waitFor(() => phase(again.app), (s) => s.phase === "unlocked", 60_000);
    assert.equal(st2.offline, true);
  } finally {
    await again.app.close();
  }
});

test("server stopped and nothing cached yet: first run refuses the address; a configured app shows a clear error page", { skip }, async () => {
  const first = await launch();
  try {
    const setup = await windowMatching(first.app, (u) => u.endsWith("/renderer/setup.html"));
    await setup.fill("#server", SERVER);
    await setup.click("#server-go");
    await setup.waitForSelector("#error:not([hidden])");
    assert.match((await setup.textContent("#error")) ?? "", /Couldn't reach/);
  } finally {
    await first.app.close();
  }
  const dir = mkdtempSync(path.join(TEST_TMP, "opw-desktop-"));
  writeFileSync(path.join(dir, "desktop-settings.json"), JSON.stringify({ serverUrl: SERVER }));
  const { app } = await launch({ userData: dir });
  try {
    const page = await windowMatching(app, (u) => u.includes("/renderer/offline.html"));
    await page.waitForSelector("#retry");
    assert.equal(await page.textContent("#server"), SERVER);
    assert.ok((await page.getAttribute("#retry", "href"))?.startsWith(SERVER));
    assert.equal(await page.evaluate(() => typeof (window as unknown as { openPasswordDesktop?: unknown }).openPasswordDesktop), "undefined");
    await shot(page, "offline-error-page");
  } finally {
    await app.close();
  }
});
