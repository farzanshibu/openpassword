/**
 * Auto-update (electron-updater, generic feed): set in Desktop Settings, checked against a local feed. Installing
 * isn't tested: macOS only installs an update signed by the same Developer ID (Squirrel.Mac), and the test build
 * isn't signed. Also checks the vault page can't point updates elsewhere.
 */
import assert from "node:assert/strict";
import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { after, before, test } from "node:test";
import type { ElectronApplication } from "playwright";
import { SERVER, hook, launch, sleep, windowMatching } from "./fixtures.ts";

let feed: Server;
let feedUrl = "";
let latest = "9.9.9";
const requests: string[] = [];
const yml = () =>
  [
    `version: ${latest}`,
    "files:",
    `  - url: OpenPassword-${latest}-arm64-mac.zip`,
    "    sha512: VGhpcyBpcyBub3QgYSByZWFsIGJ1aWxkLg==",
    "    size: 1024",
    `path: OpenPassword-${latest}-arm64-mac.zip`,
    "sha512: VGhpcyBpcyBub3QgYSByZWFsIGJ1aWxkLg==",
    `releaseDate: '2026-12-01T00:00:00.000Z'`,
    "",
  ].join("\n");

let app: ElectronApplication;

before(async () => {
  feed = createServer((req, res) => {
    requests.push(req.url ?? "");
    if (/latest(-mac|-linux(-arm64)?)?\.yml(\?|$)/.test(req.url ?? "")) {
      res.writeHead(200, { "content-type": "text/yaml" });
      res.end(yml());
    } else {
      res.writeHead(404);
      res.end();
    }
  });
  await new Promise<void>((r) => feed.listen(0, "127.0.0.1", () => r()));
  feedUrl = `http://127.0.0.1:${(feed.address() as AddressInfo).port}/feed`;
  // on Linux only the AppImage updates itself (electron-updater looks for APPIMAGE); nothing is downloaded here
  ({ app } = await launch(process.platform === "linux" ? { env: { APPIMAGE: "/tmp/OpenPassword-test.AppImage" } } : {}));
});
after(async () => {
  await app?.close();
  feed?.close();
});

test("off by default; turned on with a feed address in Desktop Settings; finds a newer version", async () => {
  assert.equal((await hook<{ state: string }>(app, "updateStatus")).state, "disabled");
  await hook(app, "showSettingsWindow");
  const prefs = await windowMatching(app, (u) => u.endsWith("/renderer/settings.html"));
  await prefs.waitForSelector("#autoUpdate");
  assert.equal(await prefs.getAttribute("#autoUpdate", "aria-checked"), "false");
  assert.equal(await prefs.isDisabled("#check-now"), true);
  await prefs.fill("#feed", "ftp://nope.example/");
  await prefs.click("#feed-form button[type=submit]");
  await prefs.waitForSelector("#feed-error:not([hidden])");
  await prefs.fill("#feed", feedUrl);
  await prefs.click("#feed-form button[type=submit]");
  await prefs.click("#autoUpdate");
  await prefs.waitForFunction(() => !(document.getElementById("check-now") as HTMLButtonElement).disabled);
  await prefs.click("#check-now");
  await prefs.waitForFunction(() => /Version 9\.9\.9 is available/.test(document.getElementById("update-status")!.textContent ?? ""), null, { timeout: 20_000 });
  assert.ok(requests.some((r) => /^\/feed\/latest(-mac|-linux(-arm64)?)?\.yml/.test(r)), JSON.stringify(requests));
  const st = await hook<{ state: string; version?: string }>(app, "updateStatus");
  assert.deepEqual([st.state, st.version], ["available", "9.9.9"]);
});

test("an older or equal version on the feed: up to date", async () => {
  latest = "0.0.1";
  const st = await hook<{ state: string }>(app, "checkForUpdates");
  assert.equal(st.state, "not-available");
});

test("the server's web page can't change the update feed or the SSH agent", async () => {
  const setup = await windowMatching(app, (u) => u.endsWith("/renderer/setup.html"));
  await setup.fill("#server", SERVER);
  await setup.click("#server-go");
  const main = await windowMatching(app, (u) => u.startsWith(SERVER));
  await main.waitForURL(/\/signin/, { timeout: 60_000 });
  const after = await main.evaluate(async () => {
    const b = (window as unknown as { openPasswordDesktop: { settings: { set(p: unknown): Promise<unknown>; get(): Promise<Record<string, unknown>> } } }).openPasswordDesktop;
    await b.settings.set({ updateFeedUrl: "https://evil.example/", autoUpdate: true, sshAgent: true, fillPressEnter: true });
    return b.settings.get();
  });
  await sleep(200);
  const s = await hook<{ updateFeedUrl: string; sshAgent: boolean; fillPressEnter: boolean }>(app, "settings");
  assert.equal(s.updateFeedUrl, `${feedUrl}/`);
  assert.equal(s.sshAgent, false);
  assert.equal(s.fillPressEnter, true, "allowed keys still work");
  assert.equal(after.updateFeedUrl, `${feedUrl}/`);
});
