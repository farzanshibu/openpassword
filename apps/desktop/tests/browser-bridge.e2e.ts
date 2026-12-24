/**
 * "Unlock browsers with OpenPassword", for real: the built extension in Playwright's Chromium, started by the browser's
 * own native messaging, against the desktop app. Only the approval question is replaced
 * (OPENPASSWORD_DESKTOP_TEST_BROWSER_APPROVAL); telling which program asks is the real path.
 *
 *   npm run build -w @openpassword/extension          (or OPENPASSWORD_EXTENSION_DIST=<another build>)
 *   npx playwright install chromium
 *
 * The test's copy of the extension has the nativeMessaging permission from the start: nobody can answer the browser's
 * permission question here. OPENPASSWORD_TEST_OLD_WEB=1: see cli-unlock.e2e.ts.
 */
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { cpSync, existsSync, mkdtempSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync } from "node:fs";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { after, before, describe, test } from "node:test";
import { chromium, type BrowserContext, type ElectronApplication, type Page } from "playwright";
import { ApiClient, login, rawSymKey, toB64 } from "../../../packages/core/src/index.ts";
import { newBrowserKey, startPairing, unlockRequest } from "../../extension/src/shared/desktopbridge.ts";
import { APP_DIR, SERVER, TEST_TMP, createAccount, hook, launch, sleep, windowMatching, type TestAccount } from "./fixtures.ts";
import { unattended } from "../../extension/tests/unattended.ts";

/** (in pages of the extension) */
declare const chrome: { runtime: { sendMessage(m: object): Promise<unknown> }; storage: { local: { get(k: null): Promise<Record<string, unknown>> } } };

const skip = process.platform === "win32" ? "not supported on Windows" : false;
const DIST = unattended(process.env.OPENPASSWORD_EXTENSION_DIST ?? path.join(APP_DIR, "../extension/dist"));
const HOST = "org.openpassword.desktop.json";

let a: TestAccount;
let app: ElectronApplication;
let main: Page;
let prefs: Page;
let work: string;
let sock: string;
let relay: string;
let ext: string;
let profile: string;
let browser: BrowserContext;
let id: string;
let ctl: Page;

async function until<T>(what: string, fn: () => Promise<T> | T, ms = 15_000): Promise<NonNullable<T>> {
  for (const end = Date.now() + ms; ; ) {
    const v = await fn();
    if (v) return v as NonNullable<T>;
    if (Date.now() > end) throw new Error(`timed out: ${what}`);
    await sleep(150);
  }
}
const appPhase = (p: string) => until(`the app ${p}`, async () => (await hook<{ phase: string }>(app, "vaultState")).phase === p, 30_000);
async function unlockApp() {
  await main.fill("input[aria-label=Password]", a.password);
  await main.click("button[type=submit]");
  await appPhase("unlocked");
}
const lockApp = () => hook(app, "lockNow", "menu");

async function startBrowser() {
  browser = await chromium.launchPersistentContext(profile, { channel: "chromium", headless: true, chromiumSandbox: true, args: [`--disable-extensions-except=${ext}`, `--load-extension=${ext}`] });
  const worker = browser.serviceWorkers()[0] ?? (await browser.waitForEvent("serviceworker"));
  id = new URL(worker.url()).host;
  ctl = await browser.newPage();
  await ctl.goto(`chrome-extension://${id}/icons/icon-16.png`);
}
async function ask<T = Record<string, unknown>>(type: string, m: object = {}): Promise<T> {
  const r = (await ctl.evaluate((x) => chrome.runtime.sendMessage(x), { type, ...m })) as { ok: boolean; data: T; error?: string };
  if (!r.ok) throw new Error(r.error);
  return r.data;
}
interface State {
  phase: string;
  offline: boolean;
  desktop: { connected: boolean };
  lockReason: string | null;
}
const state = () => ask<State>("state");
const popup = async () => {
  const p = await browser.newPage();
  await p.goto(`chrome-extension://${id}/popup.html?standalone=1`);
  return p;
};

/** a program that isn't a browser, speaking to the relay as an extension would */
function program(cmd: string) {
  const child = spawn(cmd, [], { stdio: ["pipe", "pipe", "inherit"] });
  let buf = Buffer.alloc(0);
  const got: Record<string, string>[] = [];
  child.stdout.on("data", (d: Buffer) => {
    buf = Buffer.concat([buf, d]);
    while (buf.length >= 4 && buf.length >= 4 + buf.readUInt32LE(0)) {
      got.push(JSON.parse(buf.toString("utf8", 4, 4 + buf.readUInt32LE(0))));
      buf = buf.subarray(4 + buf.readUInt32LE(0));
    }
  });
  return {
    next: () => until("an answer", () => got.shift()),
    send: (m: object) => {
      const body = Buffer.from(JSON.stringify({ v: 1, ...m }));
      const head = Buffer.alloc(4);
      head.writeUInt32LE(body.length);
      child.stdin.write(Buffer.concat([head, body]));
    },
    ended: new Promise<void>((r) => child.on("exit", () => r())),
    kill: () => child.kill(),
  };
}

describe("unlocking a browser with the desktop app", { skip, timeout: 300_000 }, () => {
  before(async () => {
    work = mkdtempSync(path.join(TEST_TMP, "opw-browser-"));
    const dir = mkdtempSync(path.join(os.tmpdir(), "opwb-")); // Unix socket paths are limited to ~104 bytes
    sock = path.join(dir, "browser.sock");
    relay = path.join(dir, "browser-relay-dev");
    ext = path.join(work, "ext");
    cpSync(DIST, ext, { recursive: true });
    const manifest = JSON.parse(readFileSync(path.join(ext, "manifest.json"), "utf8")) as { permissions: string[]; optional_permissions?: string[] };
    assert.ok(!manifest.permissions.includes("nativeMessaging") && manifest.optional_permissions?.includes("nativeMessaging"), "people are only asked for it when they connect the app");
    writeFileSync(path.join(ext, "manifest.json"), JSON.stringify({ ...manifest, permissions: [...manifest.permissions, "nativeMessaging"], optional_permissions: undefined }));
    profile = path.join(work, "profile");
    a = await createAccount();
    ({ app } = await launch({ env: { OPENPASSWORD_DESKTOP_TEST_BROWSER_SOCKET: sock, OPENPASSWORD_DESKTOP_TEST_BROWSER_APPROVAL: "approve", OPENPASSWORD_DESKTOP_TEST_BROWSERS_HOME: path.join(work, "home") } }));
    const setup = await windowMatching(app, (u) => u.endsWith("/renderer/setup.html"));
    await setup.fill("#server", SERVER);
    await setup.click("#server-go");
    main = await windowMatching(app, (u) => u.startsWith(SERVER));
    await main.waitForURL(/\/signin/, { timeout: 60_000 });
    await main.fill("input[type=email]", a.email);
    await main.fill("input[placeholder^=K2]", a.secretKey);
    await main.fill("input[autocomplete=current-password]", a.password);
    await main.click("button[type=submit]");
    await appPhase("unlocked");
    if (process.env.OPENPASSWORD_TEST_OLD_WEB) {
      const api = new ApiClient({ baseUrl: SERVER });
      const r = await login(api, { email: a.email, secretKey: a.secretKey, password: a.password }, "desktop test script");
      const key = toB64(await rawSymKey(r.keys));
      await api.signout().catch(() => {});
      await hook(app, "setBrowserTestKey", key);
    }
    await startBrowser();
    await ask("signIn", { serverUrl: SERVER, email: a.email, secretKey: a.secretKey, password: a.password });
    assert.equal((await state()).phase, "unlocked");
  });
  after(async () => {
    await browser?.close().catch(() => {});
    await app?.close();
    rmSync(work, { recursive: true, force: true });
    rmSync(path.dirname(sock), { recursive: true, force: true });
  });

  test("off by default: no socket, no relay, and the extension says what to do", async () => {
    assert.equal((await hook<{ enabled: boolean }>(app, "browserUnlockStatus")).enabled, false);
    assert.ok(!existsSync(sock) && !existsSync(relay));
    const [w] = await Promise.all([browser.waitForEvent("page"), ask("desktopConnect")]);
    await w.getByText("can't find the desktop app").waitFor();
    await w.close();
  });

  test("turned on in Desktop Settings: only the listed extension, a socket only this user can use", async () => {
    await hook(app, "showSettingsWindow");
    prefs = await windowMatching(app, (u) => u.endsWith("/renderer/settings.html"));
    await prefs.click("#browserUnlock");
    await prefs.fill("#browser-id", "not an id");
    await prefs.click("#browser-id-form button");
    await prefs.locator("#browser-id-error").waitFor();
    await prefs.fill("#browser-id", id);
    await prefs.click("#browser-id-form button");
    await prefs.locator("#browser-ids", { hasText: id }).waitFor();
    // what "Add Browser…" does with the chosen folder (the picker itself is the system's)
    await hook(app, "addBrowserFolder", profile);
    const file = path.join(profile, "NativeMessagingHosts", HOST);
    await until("the host manifest", () => existsSync(file));
    const m = JSON.parse(readFileSync(file, "utf8"));
    assert.deepEqual(m.allowed_origins, [`chrome-extension://${id}/`]);
    assert.equal(m.path, relay);
    await until("the socket", () => existsSync(sock));
    assert.equal(statSync(sock).mode & 0o777, 0o600);
    assert.equal(statSync(path.dirname(sock)).mode & 0o077, 0);
    assert.equal(statSync(relay).mode & 0o777, 0o700);
  });

  test("connecting: the window shows the code the app asks about, and the app names the browser", async () => {
    const [w] = await Promise.all([browser.waitForEvent("page"), ask("desktopConnect")]);
    const code = until("the code", async () => (await w.locator("#pair-code").textContent({ timeout: 200 }).catch(() => null)) ?? null, 8000).catch(() => null);
    await w.getByText("Connected.").waitFor({ timeout: 20_000 });
    const [asked] = await hook<{ what: string; program: string; code: string }[]>(app, "browserUnlockRequests");
    assert.equal(asked.what, "connect");
    assert.match(asked.program, /chrom/i);
    assert.match(asked.code, /^\d{3} \d{3}$/);
    const shown = await code;
    if (shown) assert.equal(shown, asked.code);
    await w.close();
    assert.equal((await state()).desktop.connected, true);
    await prefs.locator("#browser-connected .key").waitFor();
  });

  test("unlocks without the password, and locks when the app locks", async () => {
    await ask("lock");
    const p = await popup();
    await p.click("#desktop-unlock");
    await until("unlocked", async () => (await state()).phase === "unlocked");
    assert.equal((await state()).offline, false);
    const { items } = await ask<{ items: unknown[] }>("items");
    assert.ok(items.length > 0);
    if (!p.isClosed()) await p.close();
    await lockApp();
    await until("the browser locked too", async () => (await state()).phase === "locked");
    assert.match((await state()).lockReason ?? "", /desktop app/);
    await appPhase("locked");
    await assert.rejects(ask("desktopUnlock"), /desktop app is locked/);
  });

  test("the session survives a stopped background, and still ends with the app's", async () => {
    await unlockApp();
    await ask("desktopUnlock");
    const cdp = await browser.newCDPSession(ctl);
    await cdp.send("ServiceWorker.enable");
    await cdp.send("ServiceWorker.stopAllWorkers");
    await sleep(500);
    assert.equal((await state()).phase, "unlocked");
    await sleep(1500);
    assert.equal((await state()).phase, "unlocked", "the app says it still stands");
    await lockApp();
    await until("locked", async () => (await state()).phase === "locked");
    await unlockApp();
  });

  test("after a browser restart: unlocked with its server session, which was only kept sealed", async () => {
    await browser.close();
    await startBrowser();
    assert.equal((await state()).phase, "locked");
    const local = (await ctl.evaluate(() => chrome.storage.local.get(null))) as Record<string, unknown>;
    const sealed = Object.entries(local).find(([k]) => k.endsWith(":sealed"))?.[1] as object;
    assert.deepEqual(Object.keys(sealed).sort(), ["ct", "iv"]);
    await ask("desktopUnlock");
    const s = await state();
    assert.deepEqual([s.phase, s.offline], ["unlocked", false]);
    await ask("sync");
    assert.equal((await state()).offline, false);
  });

  test("another program gets nothing without being connected on screen, nor with the browser's name", async () => {
    const connected = (await hook<{ browsers: { id: string }[] }>(app, "browserUnlockStatus")).browsers[0].id;
    const key = await newBrowserKey();
    const p = program(relay);
    const { challenge } = await p.next();
    p.send((await unlockRequest(key, challenge, connected, SERVER, a.userId)).request);
    assert.deepEqual(await p.next(), { v: 1, op: "refused", code: "unknown" });
    await p.ended;
    // nonsense, and a pairing that reveals something else than it committed to
    const q = program(relay);
    await q.next();
    q.send({ op: "pair", commit: (await startPairing(key)).commit });
    await q.next();
    q.send({ op: "reveal", ...(await startPairing(await newBrowserKey())).reveal });
    assert.equal((await q.next()).code, "invalid");
    assert.equal((await hook<unknown[]>(app, "browserUnlockRequests")).filter((r) => (r as { what: string }).what === "connect").length, 1, "nobody was asked");
  });

  test("a program that is connected gets the key only for the app's account, and is named for what it is", async () => {
    const key = await newBrowserKey();
    const start = await startPairing(key);
    const p = program(relay);
    const hello = await p.next();
    p.send({ op: "pair", commit: start.commit });
    const { nonce } = await p.next();
    p.send({ op: "reveal", ...start.reveal });
    const paired = await p.next();
    assert.equal(paired.op, "paired");
    const asked = (await hook<{ what: string; program: string; code: string }[]>(app, "browserUnlockRequests")).at(-1)!;
    assert.equal(asked.code, await start.code(hello.challenge, nonce));
    assert.equal(path.basename(asked.program), path.basename(process.execPath));

    const other = program(relay);
    other.send((await unlockRequest(key, (await other.next()).challenge, paired.browser, SERVER, "somebody-else")).request);
    assert.equal((await other.next()).code, "account");

    const r = program(relay);
    const u = await unlockRequest(key, (await r.next()).challenge, paired.browser, SERVER, a.userId);
    r.send(u.request);
    const answer = await r.next();
    assert.equal(answer.op, "key");
    assert.equal((await u.open(answer as never)).length, 32);
    await prefs.locator("#browser-connected .key", { hasText: path.basename(process.execPath) }).getByRole("button").click();
    assert.equal((await r.next()).op, "lock", "disconnected in Desktop Settings: its session ends");
    await r.ended;
    assert.equal((await state()).phase, "unlocked", "the browser's own session goes on");
  });

  test("nothing secret is on disk, and turning it off removes everything", async () => {
    const data = await app.evaluate(({ app: x }) => x.getPath("userData"));
    const stored = JSON.parse(readFileSync(path.join(data, "browsers.json"), "utf8")) as { browsers: Record<string, unknown>[] };
    assert.deepEqual(Object.keys(stored.browsers[0]).sort(), ["at", "exe", "id", "key", "name", "team"]);
    await prefs.click("#browserUnlock");
    await until("gone", () => !existsSync(sock) && !existsSync(relay) && !readdirSync(path.join(profile, "NativeMessagingHosts")).includes(HOST));
    await until("the browser locked", async () => (await state()).phase === "locked");
    await assert.rejects(new Promise((_, no) => net.connect(sock).on("error", no)));
  });
});
