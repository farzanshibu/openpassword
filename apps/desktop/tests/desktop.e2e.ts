/**
 * End-to-end tests: drives the built app (dist/) with Playwright's Electron driver against a running OpenPassword
 * server (OPENPASSWORD_TEST_SERVER, default http://localhost:3001; OPENPASSWORD_TEST_OUTBOX = its outbox folder for sign-up codes).
 *
 *   npm run test:e2e -w @openpassword/desktop
 *
 * Touch ID can't be automated: these runs set OPENPASSWORD_DESKTOP_TEST_BIOMETRICS (approve/deny), honoured only in a
 * development build with OPENPASSWORD_DESKTOP_TEST=1 (see src/main/env.ts); everything after the prompt is real
 * (safeStorage encryption, the unlock path in the web app).
 */
import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";
import path from "node:path";
import { after, before, describe, test } from "node:test";
import type { ElectronApplication, Page } from "playwright";
import QRCode from "qrcode";
import { SERVER, createAccount, fetchItems, hook, launch, setupCode, sleep, windowMatching, type TestAccount } from "./fixtures.ts";

const SHOTS = process.env.OPENPASSWORD_TEST_SHOTS ?? "";
const shot = async (p: Page, name: string) => SHOTS && (await p.screenshot({ path: path.join(SHOTS, `${name}.png`) }));

interface VaultState {
  phase: string;
  userId: string | null;
  autoLockMinutes: number;
  clipboardClearSeconds: number;
  offline: boolean;
}

async function waitPhase(app: ElectronApplication, phase: string, timeout = 30_000): Promise<VaultState> {
  const end = Date.now() + timeout;
  let st: VaultState | null = null;
  while (Date.now() < end) {
    st = await hook<VaultState>(app, "vaultState");
    if (st.phase === phase) return st;
    await sleep(200);
  }
  throw new Error(`vault never became ${phase} (last: ${JSON.stringify(st)})`);
}

const appWindow = (app: ElectronApplication) => windowMatching(app, (u) => u.startsWith(SERVER));
const clipboardText = (app: ElectronApplication) => app.evaluate(({ clipboard }) => clipboard.readText());

async function firstRunWithServer(app: ElectronApplication): Promise<Page> {
  const setup = await windowMatching(app, (u) => u.endsWith("/renderer/setup.html"));
  await setup.waitForSelector("#server");
  await setup.fill("#server", SERVER);
  await setup.click("#server-go");
  const main = await appWindow(app);
  await main.waitForURL(/\/signin/, { timeout: 60_000 });
  return main;
}

async function signIn(main: Page, a: TestAccount, prefs?: Record<string, unknown>) {
  if (prefs) {
    await main.evaluate((p) => localStorage.setItem("opw.prefs", JSON.stringify(p)), prefs);
    await main.reload();
  }
  await main.fill("input[type=email]", a.email);
  await main.fill("input[placeholder^=K2]", a.secretKey);
  await main.fill("input[autocomplete=current-password]", a.password);
  await main.click("button[type=submit]");
  await main.waitForURL(/\/app/, { timeout: 60_000 });
}

async function unlockWithPassword(main: Page, a: TestAccount) {
  await main.fill("input[aria-label=Password]", a.password);
  await main.click("button[type=submit]");
}

async function openQuickAccess(app: ElectronApplication): Promise<Page> {
  await hook(app, "showQuickAccess");
  const qa = await windowMatching(app, (u) => u.endsWith("/renderer/quick-access.html"));
  await qa.waitForFunction(() => document.activeElement?.id === "q" || !document.getElementById("view-locked")!.hidden || !document.getElementById("view-unavailable")!.hidden);
  return qa;
}

/** Searches and waits until the selected (first) result is the one asked for. */
async function qaSearch(qa: Page, text: string) {
  await qa.fill("#q", text);
  try {
    await qa.waitForFunction((t) => document.querySelector("#list li.sel .title")?.textContent?.toLowerCase().includes(t), text.toLowerCase(), { timeout: 10_000 });
  } catch (e) {
    await shot(qa, `qa-search-failed-${text.replace(/\W/g, "")}`);
    const views = await qa.evaluate(() => ({ titles: [...document.querySelectorAll("#list li .title")].map((x) => x.textContent), status: document.getElementById("status")?.textContent, hidden: [...document.querySelectorAll("section")].map((x) => `${x.id}:${(x as HTMLElement).hidden}`) }));
    throw new Error(`search "${text}" failed: ${JSON.stringify(views)} (${(e as Error).message})`);
  }
}

describe("first run", () => {
  test("with a server address: setup window → sign-in page with the desktop bridge", async () => {
    const a = await createAccount();
    const { app } = await launch();
    try {
      const setup = await windowMatching(app, (u) => u.endsWith("/renderer/setup.html"));
      await setup.fill("#server", "example.invalid");
      await setup.click("#server-go");
      await setup.waitForSelector("#error:not([hidden])");
      assert.match((await setup.textContent("#error")) ?? "", /Couldn't reach/);
      await shot(setup, "setup-error");
      const main = await firstRunWithServer(app);
      assert.equal(await main.evaluate(() => typeof (window as unknown as { openPasswordDesktop?: unknown }).openPasswordDesktop), "object");
      await signIn(main, a);
      const st = await waitPhase(app, "unlocked");
      assert.equal(st.userId, a.userId);
      await shot(main, "unlocked");
    } finally {
      await app.close();
    }
  });

  test("with a setup code (text and QR image on the clipboard): sign-in is prefilled from the URL fragment", async () => {
    const a = await createAccount();
    const { app } = await launch();
    try {
      const setup = await windowMatching(app, (u) => u.endsWith("/renderer/setup.html"));
      await setup.waitForSelector("#paste");
      // a screenshot of the QR code on the clipboard
      const png = await QRCode.toBuffer(setupCode(a), { margin: 2, width: 420 });
      await app.evaluate(async ({ clipboard, ClipboardItem }, b64) => {
        await clipboard.write([new ClipboardItem({ "image/png": new Blob([Buffer.from(b64, "base64")], { type: "image/png" }) })]);
      }, png.toString("base64"));
      await setup.click("#paste");
      await setup.waitForSelector("#found:not([hidden])");
      assert.equal(await setup.textContent("#found-email"), a.email);
      assert.equal(await setup.textContent("#found-server"), SERVER);
      // and as text
      await app.evaluate(async ({ clipboard }, c) => clipboard.writeText(`Setup code: ${c}`), setupCode(a));
      await setup.click("#paste");
      await setup.waitForSelector("#found:not([hidden])");
      await shot(setup, "setup-found");
      await setup.click("#found-go");
      const main = await appWindow(app);
      await main.waitForURL(/\/signin/, { timeout: 60_000 });
      await main.waitForFunction(() => (document.querySelector("input[type=email]") as HTMLInputElement | null)?.value);
      assert.equal(await main.inputValue("input[type=email]"), a.email);
      assert.equal(await main.inputValue("input[placeholder^=K2]"), a.secretKey);
      assert.equal(new URL(main.url()).hash, "", "the Secret Key is removed from the address right away");
      assert.ok(!new URL(main.url()).search.includes("K2"), "never in the query string");
      await shot(main, "signin-prefilled");
      await main.fill("input[autocomplete=current-password]", a.password);
      await main.click("button[type=submit]");
      await waitPhase(app, "unlocked", 60_000);
    } finally {
      await app.close();
    }
  });

  test("a setup-code deep link while running opens the prefilled sign-in", async () => {
    const a = await createAccount();
    const { app } = await launch();
    try {
      const main = await firstRunWithServer(app);
      await hook(app, "handleDeepLink", setupCode(a));
      await main.waitForFunction((email) => (document.querySelector("input[type=email]") as HTMLInputElement | null)?.value === email, a.email, { timeout: 30_000 });
      assert.equal(await main.inputValue("input[placeholder^=K2]"), a.secretKey);
    } finally {
      await app.close();
    }
  });
});

describe("signed in", () => {
  let a: TestAccount;
  let app: ElectronApplication;
  let main: Page;
  let userData: string;

  before(async () => {
    a = await createAccount();
    ({ app, userData } = await launch());
    main = await firstRunWithServer(app);
    await signIn(main, a, { clipboardClearSeconds: 3 });
    await waitPhase(app, "unlocked", 60_000);
  });
  after(async () => {
    await app?.close();
  });

  test("lock from the tray / menu, then unlock with the password", async () => {
    await hook(app, "lockNow", "tray");
    await waitPhase(app, "locked");
    await main.waitForSelector("input[aria-label=Password]");
    await shot(main, "locked");
    await unlockWithPassword(main, a);
    await waitPhase(app, "unlocked", 60_000);
  });

  test("locks on system sleep and screen lock", async () => {
    await app.evaluate(({ powerMonitor }) => powerMonitor.emit("suspend"));
    await waitPhase(app, "locked");
    await unlockWithPassword(main, a);
    await waitPhase(app, "unlocked", 60_000);
    await app.evaluate(({ powerMonitor }) => powerMonitor.emit("lock-screen"));
    await waitPhase(app, "locked");
    await unlockWithPassword(main, a);
    await waitPhase(app, "unlocked", 60_000);
  });

  test("locks after the auto-lock time of system idle (the account policy caps the setting)", async () => {
    const st = await hook<VaultState>(app, "vaultState");
    assert.equal(st.autoLockMinutes, 10, "personal default 10 min under a 1440 min policy");
    await hook(app, "setIdleSeconds", 9 * 60);
    await sleep(2500);
    assert.equal((await hook<VaultState>(app, "vaultState")).phase, "unlocked", "not yet");
    await hook(app, "setIdleSeconds", 10 * 60 + 1);
    await waitPhase(app, "locked", 10_000);
    await hook(app, "setIdleSeconds", 0);
    await unlockWithPassword(main, a);
    await waitPhase(app, "unlocked", 60_000);
  });

  test("settings: the Desktop app section, Touch ID on (key stored encrypted), unlock with Touch ID", async () => {
    await hook(app, "openSettings");
    const section = main.locator("[data-testid=desktop-settings]");
    await section.waitFor();
    await shot(main, "settings-desktop");
    const toggle = main.locator('button[role=switch][aria-label="Unlock with Touch ID"]');
    assert.equal(await toggle.getAttribute("aria-checked"), "false");
    await toggle.click();
    await main.waitForFunction(() => document.querySelector('button[role=switch][aria-label="Unlock with Touch ID"]')?.getAttribute("aria-checked") === "true");
    const stored = JSON.parse(readFileSync(path.join(userData, "unlock-keys.json"), "utf8"));
    assert.equal(stored.entries.length, 1);
    assert.equal(stored.entries[0].userId, a.userId);
    assert.equal(stored.entries[0].origin, SERVER);
    assert.ok(!/[A-Za-z0-9+/]{43}=/.test(Buffer.from(stored.entries[0].data, "base64").toString("latin1")), "the key isn't stored in the clear");

    // shortcut + start in tray persist in desktop-settings.json
    await main.locator('button[role=switch][aria-label="Start in the menu bar"], button[role=switch][aria-label="Start in the system tray"]').click();
    await sleep(300);
    assert.equal(JSON.parse(readFileSync(path.join(userData, "desktop-settings.json"), "utf8")).startInTray, true);
    await main.keyboard.press("Escape");

    await hook(app, "lockNow", "menu");
    await waitPhase(app, "locked");
    const bio = main.getByRole("button", { name: "Unlock with Touch ID" });
    await bio.waitFor();
    await shot(main, "locked-touchid");
    if ((await hook<VaultState>(app, "vaultState")).phase === "locked") await bio.click();
    await waitPhase(app, "unlocked", 30_000);
  });

  test("Quick Access: search, copy (clipboard cleared after the set time), one-time code, card and identity fields", async () => {
    const qa = await openQuickAccess(app);
    await qaSearch(qa, "acme");
    await shot(qa, "qa-search");
    await qa.keyboard.press("ControlOrMeta+c");
    await qa.waitForFunction(() => /copied/i.test(document.getElementById("status")!.textContent ?? ""));
    assert.equal(await clipboardText(app), "alice@acme.test");
    await qa.keyboard.press("ControlOrMeta+Shift+c");
    await qa.waitForFunction(() => /Password copied — clears in 3s/.test(document.getElementById("status")!.textContent ?? ""));
    assert.equal(await clipboardText(app), 'S3cret-"quote"\\back+^%~(x){y}[z]');
    await sleep(3600);
    assert.equal(await clipboardText(app), "", "cleared by the main process");

    await qa.keyboard.press("ControlOrMeta+Alt+c");
    await qa.waitForFunction(() => /copied/i.test(document.getElementById("status")!.textContent ?? ""));
    assert.match(await clipboardText(app), /^\d{6}$/);

    // search results never contain secrets
    const html = await qa.content();
    assert.ok(!html.includes("S3cret"), "no password in the Quick Access page");
    assert.ok(!html.includes("JBSWY3DPEHPK3PXP"), "no TOTP secret in the Quick Access page");

    await qaSearch(qa, "visa");
    await qa.locator(".field", { hasText: "number" }).first().getByRole("button", { name: "Copy" }).click();
    await qa.waitForFunction(() => /copied/i.test(document.getElementById("status")!.textContent ?? ""));
    assert.equal(await clipboardText(app), "4111111111111111");
    assert.ok(!(await qa.content()).includes("4111111111111111"));
    await shot(qa, "qa-card");

    await qaSearch(qa, "alice example");
    await qa.locator(".field", { hasText: "first name" }).getByRole("button", { name: "Copy" }).click();
    await sleep(300);
    assert.equal(await clipboardText(app), "Alice");
  });

  test("vault page: copying a password goes through the main process, which clears it even without focus", async () => {
    await main.bringToFront();
    await main.locator("[data-item-row]", { hasText: "Acme Corp" }).first().click();
    // the password field's value ("Click to copy"), found by its label
    const clicked = await main.evaluate(() => {
      const values = [...document.querySelectorAll<HTMLElement>('[title="Click to copy"]')];
      const pw = values.find((v) => v.parentElement?.textContent?.trim().toLowerCase().startsWith("password"));
      pw?.click();
      return !!pw;
    });
    assert.ok(clicked, "password field found");
    await main.waitForFunction(() => /copied — clears in 3s/i.test(document.body.innerText));
    assert.equal(await clipboardText(app), 'S3cret-"quote"\\back+^%~(x){y}[z]');
    // A page can't read or clear the clipboard while its window isn't focused, so this only passes when the
    // desktop app's main process made the copy.
    await app.evaluate(({ BrowserWindow }) => BrowserWindow.getAllWindows().forEach((w) => w.blur()));
    await sleep(3600);
    assert.equal(await clipboardText(app), "", "cleared by the main process while the window wasn't focused");
  });

  test("Quick Access: Fill builds the auto-type command (secrets only on stdin)", async () => {
    const qa = await openQuickAccess(app);
    await qaSearch(qa, "gitforge");
    await qa.keyboard.press("Enter");
    await sleep(500);
    const plan = await hook<{ platform: string; steps: { command: string; args: string[]; stdin?: string }[] }>(app, "lastAutoTypePlan");
    assert.equal(plan.platform, process.platform);
    if (process.platform === "darwin") {
      assert.deepEqual([plan.steps[0].command, ...plan.steps[0].args], ["/usr/bin/osascript", "-"]);
      assert.match(plan.steps[0].stdin!, /keystroke "«username»"\n {2}key code 48\n {2}delay 0\.05\n {2}keystroke "«password»"/);
      assert.doesNotMatch(plan.steps[0].stdin!, /key code 36/, "no Return unless turned on");
    }
    assert.ok(!JSON.stringify(plan).includes("hunter2"));
  });

  test("Quick Access: open website goes to the default browser", async () => {
    await app.evaluate(({ shell }) => {
      const g = globalThis as unknown as { __opened: string[] };
      g.__opened = [];
      shell.openExternal = async (u: string) => void g.__opened.push(u);
    });
    const qa = await openQuickAccess(app);
    await qaSearch(qa, "acme");
    await qa.keyboard.press("ControlOrMeta+o");
    await sleep(500);
    assert.deepEqual(await app.evaluate(() => (globalThis as Record<string, unknown>).__opened), ["https://acme.test/login"]);
  });

  test("Quick Access: save a new login with a generated password", async () => {
    const qa = await openQuickAccess(app);
    await qa.keyboard.press("ControlOrMeta+n");
    await qa.waitForSelector("#view-new:not([hidden])");
    await qa.waitForFunction(() => (document.getElementById("new-password") as HTMLInputElement).value.length >= 12);
    await qa.fill("#new-title", "Desk Saved");
    await qa.fill("#new-url", "saved.example");
    await qa.fill("#new-username", "carol");
    const generated = await qa.inputValue("#new-password");
    await shot(qa, "qa-new-login");
    await qa.click("#new-save");
    await qa.waitForFunction(() => /Login saved/.test(document.getElementById("status")!.textContent ?? ""), null, { timeout: 20_000 });
    const saved = (await fetchItems(a)).find((i) => i.title === "Desk Saved");
    assert.ok(saved, "saved on the server");
    const fields = saved.sections.flatMap((s) => s.fields);
    assert.equal(fields.find((f) => f.purpose === "USERNAME")?.value, "carol");
    assert.equal(fields.find((f) => f.purpose === "PASSWORD")?.value, generated);
    assert.equal(saved.websites[0]?.url, "https://saved.example");
  });

  test("Quick Access while locked: unlock with Touch ID, or the password", async () => {
    await hook(app, "lockNow", "idle");
    await waitPhase(app, "locked");
    const qa = await openQuickAccess(app);
    await qa.waitForSelector("#view-locked:not([hidden])");
    assert.equal(await qa.isVisible("#unlock-bio"), true);
    await shot(qa, "qa-locked");
    await qa.click("#unlock-bio");
    await waitPhase(app, "unlocked", 30_000);
    await qa.waitForSelector("#view-results:not([hidden])");

    await hook(app, "lockNow", "idle");
    await waitPhase(app, "locked");
    await qa.waitForSelector("#view-locked:not([hidden])");
    await qa.fill("#unlock-pw", "wrong password");
    await qa.click("#unlock-go");
    await qa.waitForFunction(() => /Incorrect/.test(document.getElementById("status")!.textContent ?? ""), null, { timeout: 60_000 });
    await qa.fill("#unlock-pw", a.password);
    await qa.click("#unlock-go");
    await waitPhase(app, "unlocked", 60_000);
  });

  test("signing out turns Touch ID unlock off", async () => {
    assert.equal(JSON.parse(readFileSync(path.join(userData, "unlock-keys.json"), "utf8")).entries.length, 1);
    // sign out through the account menu
    await main.getByRole("button", { name: /Desk Tester|Desktop Test/ }).first().click();
    await main.getByText("Sign Out", { exact: true }).first().click();
    await main.getByRole("dialog").getByRole("button", { name: "Sign Out" }).click();
    await waitPhase(app, "signedOut", 30_000);
    await sleep(500);
    assert.equal(JSON.parse(readFileSync(path.join(userData, "unlock-keys.json"), "utf8")).entries.length, 0);
    assert.ok(existsSync(path.join(userData, "desktop-settings.json")));
  });

  test("hardening: other origins, navigation, new windows, permissions", async () => {
    // navigation away from the server is refused (and handed to the default browser)
    await main.evaluate(() => (window.location.href = "https://example.com/"));
    await sleep(800);
    assert.ok(main.url().startsWith(SERVER));
    assert.equal(await main.evaluate(() => window.open("https://example.com/popup")), null);
    await sleep(300);
    const opened = (await app.evaluate(() => (globalThis as Record<string, unknown>).__opened)) as string[];
    assert.ok(opened.includes("https://example.com/") && opened.includes("https://example.com/popup"), "handed to the default browser");
    assert.equal(await main.evaluate(() => Notification.requestPermission()), "denied");
    assert.equal(await main.evaluate(() => navigator.mediaDevices?.getUserMedia({ audio: true }).then(() => "granted", () => "denied") ?? "denied"), "denied");
    // the same preload on another origin exposes nothing, and the main process refuses its messages
    const other = SERVER.includes("localhost") ? SERVER.replace("localhost", "127.0.0.1") : SERVER.replace("127.0.0.1", "localhost");
    const ok = await app.evaluate(async ({ BrowserWindow }, [url, preload, origin]) => {
      const w = new BrowserWindow({ show: false, webPreferences: { preload, sandbox: true, contextIsolation: true, additionalArguments: [`--opw-origin=${origin}`] } });
      await w.loadURL(url);
      const r = await w.webContents.executeJavaScript("typeof window.openPasswordDesktop");
      w.destroy();
      return r;
    }, [`${other}/signin`, path.join(process.cwd(), "dist/preload/app.js"), SERVER] as const);
    assert.equal(ok, "undefined");
  });
});

describe("in a normal browser", () => {
  test("no bridge and no desktop UI; pasting a setup code fills the sign-in form, other servers' codes are refused", async () => {
    const a = await createAccount();
    const { app } = await launch();
    try {
      await firstRunWithServer(app);
      // a plain Chromium window: no preload, like any browser tab
      await app.evaluate(async ({ BrowserWindow }, url) => {
        const w = new BrowserWindow({ show: true, width: 900, height: 700, webPreferences: { sandbox: true, contextIsolation: true } });
        await w.loadURL(url);
      }, `${SERVER}/signin?add=1`);
      const page = await windowMatching(app, (u) => u === `${SERVER}/signin?add=1`);
      await page.waitForSelector("input[type=email]");
      assert.equal(await page.evaluate(() => typeof (window as unknown as { openPasswordDesktop?: unknown }).openPasswordDesktop), "undefined");
      assert.equal(await page.getByText("Touch ID").count(), 0);
      const paste = (selector: string, text: string) =>
        page.evaluate(
          ([sel, t]) => {
            const dt = new DataTransfer();
            dt.setData("text/plain", t);
            document.querySelector(sel)!.dispatchEvent(new ClipboardEvent("paste", { clipboardData: dt, bubbles: true, cancelable: true }));
          },
          [selector, text] as const,
        );
      await paste("input[placeholder^=K2]", setupCode({ ...a, server: "https://elsewhere.example" }));
      await page.waitForFunction(() => /elsewhere\.example/.test(document.body.textContent ?? ""));
      assert.equal(await page.inputValue("input[type=email]"), "");
      await paste("input[type=email]", `my setup code: ${setupCode(a)}`);
      await page.waitForFunction((email) => (document.querySelector("input[type=email]") as HTMLInputElement).value === email, a.email);
      assert.equal(await page.inputValue("input[placeholder^=K2]"), a.secretKey);
      await shot(page, "browser-signin-pasted");
    } finally {
      await app.close();
    }
  });
});

describe("Touch ID cancelled", () => {
  test("a cancelled prompt leaves the vault locked; the password still works", async () => {
    const a = await createAccount();
    const first = await launch();
    let main = await firstRunWithServer(first.app);
    await signIn(main, a);
    await waitPhase(first.app, "unlocked", 60_000);
    await hook(first.app, "openSettings");
    await main.locator('button[role=switch][aria-label="Unlock with Touch ID"]').click();
    await main.waitForFunction(() => document.querySelector('button[role=switch][aria-label="Unlock with Touch ID"]')?.getAttribute("aria-checked") === "true");
    await first.app.close();

    const { app } = await launch({ userData: first.userData, env: { OPENPASSWORD_DESKTOP_TEST_BIOMETRICS: "deny" } });
    try {
      main = await appWindow(app);
      await waitPhase(app, "locked");
      const bio = main.getByRole("button", { name: "Unlock with Touch ID" });
      await bio.waitFor();
      await bio.click();
      await sleep(1000);
      assert.equal((await hook<VaultState>(app, "vaultState")).phase, "locked");
      await unlockWithPassword(main, a);
      await waitPhase(app, "unlocked", 60_000);
    } finally {
      await app.close();
    }
  });
});
