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
  assert.equal(DEFAULT_SETTINGS.browserUnlock, false, "unlocking browsers is off unless turned on");
  const id = "abcdefghijklmnopabcdefghijklmnop";
  const asked = applySettingsPatch(DEFAULT_SETTINGS, { browserUnlock: true, browserExtensionIds: [id], browserFolders: ["/tmp/x"] }, PAGE_SETTINGS);
  assert.deepEqual([asked.browserUnlock, asked.browserExtensionIds, asked.browserFolders], [false, [], []], "the vault page can't turn it on or add an extension");
  assert.deepEqual(applySettingsPatch(DEFAULT_SETTINGS, { browserExtensionIds: [id, id, "https://evil.example", 3] }).browserExtensionIds, [id]);
  assert.equal(applySettingsPatch(DEFAULT_SETTINGS, { cliUnlock: true }, PAGE_SETTINGS).cliUnlock, false, "the vault page can't turn it on");
  assert.equal(fromPage.autoUpdate, false);
  assert.equal(fromPage.updateFeedUrl, null);
  assert.equal(fromPage.fillPressEnter, true);
});

test("text snippets are off, and only Desktop Settings turns them on", () => {
  assert.deepEqual([DEFAULT_SETTINGS.snippets, DEFAULT_SETTINGS.snippetsShared, DEFAULT_SETTINGS.snippetApps], [false, false, []]);
  const patch = { snippets: true, snippetsShared: true, snippetApps: [{ id: "com.apple.Terminal", name: "Terminal" }, { id: "no such id" }] };
  assert.deepEqual(applySettingsPatch(DEFAULT_SETTINGS, patch, PAGE_SETTINGS), DEFAULT_SETTINGS);
  const mine = applySettingsPatch(DEFAULT_SETTINGS, patch);
  assert.deepEqual([mine.snippets, mine.snippetsShared, mine.snippetApps], [true, true, [{ id: "com.apple.Terminal", name: "Terminal" }]]);
  assert.deepEqual(sanitizeSettings(JSON.parse(JSON.stringify(mine))), mine);
  assert.equal(sanitizeSettings({ snippets: "yes" }).snippets, false);
});

test("the page can change some settings, never the server", () => {
  const next = applySettingsPatch({ ...DEFAULT_SETTINGS, serverUrl: "https://a.example" }, { serverUrl: "https://evil.example", fillPressEnter: true });
  assert.equal(next.serverUrl, "https://a.example");
  assert.equal(next.fillPressEnter, true);
  assert.throws(() => applySettingsPatch(DEFAULT_SETTINGS, { quickAccessShortcut: "Shift+A" }));
  assert.throws(() => applySettingsPatch(DEFAULT_SETTINGS, { startInTray: "true" }));
});

test("SSH servers, approvals and notifications: the page can't change them, odd values are refused", () => {
  assert.deepEqual([DEFAULT_SETTINGS.sshHostConfig, DEFAULT_SETTINGS.expiryNotifications, DEFAULT_SETTINGS.quickAccessWebsite], [false, "off", false]);
  const patch = { sshApprovalAllApps: true, sshHostConfig: true, sshTerminal: "custom", sshTerminalCommand: "evil", sshSharedHosts: ["a".repeat(32)], expiryNotifications: "titles", quickAccessWebsite: true, sshApproval: "8h" };
  assert.deepEqual(applySettingsPatch(DEFAULT_SETTINGS, patch, PAGE_SETTINGS), DEFAULT_SETTINGS);
  const mine = applySettingsPatch(DEFAULT_SETTINGS, patch);
  assert.deepEqual([mine.sshApproval, mine.sshTerminalCommand, mine.sshSharedHosts.length], ["8h", "evil", 1]);
  assert.deepEqual(sanitizeSettings(JSON.parse(JSON.stringify(mine))), mine);
  assert.throws(() => applySettingsPatch(DEFAULT_SETTINGS, { sshApproval: "forever" }));
  assert.throws(() => applySettingsPatch(DEFAULT_SETTINGS, { sshTerminalCommand: "sh -c '{ssh} x'" }));
  assert.equal(sanitizeSettings({ sshApproval: "24h" }).sshApproval, "app");
  // a settings file from before "Once for all apps" keeps asking for each app
  assert.deepEqual([sanitizeSettings({ sshApproval: "4h" }).sshApproval, sanitizeSettings({ sshApproval: "4h" }).sshApprovalAllApps], ["4h", false]);
  assert.deepEqual(applySettingsPatch(DEFAULT_SETTINGS, { sshSharedHosts: ["../x", 3] }).sshSharedHosts, []);
});
