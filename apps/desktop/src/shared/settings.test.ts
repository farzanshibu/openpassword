import assert from "node:assert/strict";
import { test } from "node:test";
import { DEFAULT_SETTINGS, DEFAULT_SHORTCUT, PAGE_SETTINGS, applySettingsPatch, isValidAccelerator, normalizeFeedUrl, sanitizeSettings } from "./settings.ts";

test("accelerators need a modifier other than Shift", () => {
  for (const ok of [DEFAULT_SHORTCUT, "Alt+Space", "CommandOrControl+\\", "Super+F12", "Control+Alt+P", "CommandOrControl+Shift+/"]) assert.ok(isValidAccelerator(ok), ok);
  for (const bad of ["Space", "Shift+A", "A", "CommandOrControl+", "Foo+A", "CommandOrControl+CommandOrControl+A", "CommandOrControl+Shift+Enter+X", 42, null]) assert.ok(!isValidAccelerator(bad), String(bad));
});

test("settings are sanitized when read", () => {
  assert.deepEqual(sanitizeSettings(null), DEFAULT_SETTINGS);
  const s = sanitizeSettings({ serverUrl: "vault.example.com/some/path", quickAccessShortcut: "Q", launchAtLogin: "yes", startInTray: true });
  assert.equal(s.serverUrl, "https://vault.example.com");
  assert.equal(s.quickAccessShortcut, DEFAULT_SHORTCUT);
  assert.equal(s.launchAtLogin, false);
  assert.equal(s.startInTray, true);
  assert.equal(sanitizeSettings({ serverUrl: "http://example.com" }).serverUrl, null);
  assert.equal(sanitizeSettings({ serverUrl: "http://localhost:3001" }).serverUrl, "http://localhost:3001");
});

test("SSH agent and update settings", () => {
  const s = sanitizeSettings({ sshAgent: true, sshApproval: "nope", autoUpdate: true, updateFeedUrl: "http://evil.example/feed" });
  assert.equal(s.sshAgent, true);
  assert.equal(s.sshApproval, "app");
  assert.equal(s.updateFeedUrl, null, "plain http only for this computer");
  const n = applySettingsPatch(DEFAULT_SETTINGS, { sshApproval: "always", updateFeedUrl: "https://downloads.example.com/opw" });
  assert.equal(n.sshApproval, "always");
  assert.equal(n.updateFeedUrl, "https://downloads.example.com/opw/");
  assert.equal(applySettingsPatch(n, { updateFeedUrl: "" }).updateFeedUrl, null);
  assert.throws(() => applySettingsPatch(DEFAULT_SETTINGS, { updateFeedUrl: "ftp://x" }));
  assert.throws(() => applySettingsPatch(DEFAULT_SETTINGS, { updateFeedUrl: "https://u:p@x.example/" }));
  assert.equal(normalizeFeedUrl("http://127.0.0.1:4000/feed"), "http://127.0.0.1:4000/feed/");
  // the vault page can't touch them
  const fromPage = applySettingsPatch(DEFAULT_SETTINGS, { sshAgent: true, autoUpdate: true, updateFeedUrl: "https://evil.example/", fillPressEnter: true }, PAGE_SETTINGS);
  assert.equal(fromPage.sshAgent, false);
  assert.equal(DEFAULT_SETTINGS.cliUnlock, false, "unlocking opw is off unless turned on");
  assert.equal(sanitizeSettings({ cliUnlock: "yes" }).cliUnlock, false);
  assert.equal(applySettingsPatch(DEFAULT_SETTINGS, { cliUnlock: true }, PAGE_SETTINGS).cliUnlock, false, "the vault page can't turn it on");
  assert.equal(fromPage.autoUpdate, false);
  assert.equal(fromPage.updateFeedUrl, null);
  assert.equal(fromPage.fillPressEnter, true);
});

test("the page can change some settings, never the server", () => {
  const next = applySettingsPatch({ ...DEFAULT_SETTINGS, serverUrl: "https://a.example" }, { serverUrl: "https://evil.example", fillPressEnter: true });
  assert.equal(next.serverUrl, "https://a.example");
  assert.equal(next.fillPressEnter, true);
  assert.throws(() => applySettingsPatch(DEFAULT_SETTINGS, { quickAccessShortcut: "Shift+A" }));
  assert.throws(() => applySettingsPatch(DEFAULT_SETTINGS, { startInTray: "true" }));
});
