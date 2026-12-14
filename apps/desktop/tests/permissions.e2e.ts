/**
 * Vault permissions in the desktop app (docs/vault-permissions.md): a member who has a shared vault with only
 * "View items" ("Fill only") can fill its logins but not copy or type its passwords from Quick Access; its SSH keys
 * aren't served by the agent; AutoFill gets its logins marked fill-only; new logins go to a vault with "Create
 * items"; and copies and fills are reported as item usage (ids and field kinds only).
 */
import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { existsSync, mkdtempSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { after, before, test } from "node:test";
import type { ElectronApplication, Page } from "playwright";
import { generateEd25519, newId, newItem, newWebsite, PERM, type Item } from "../../../packages/core/src/index.ts";
import { APP_DIR, OTP_URI, SERVER, TEST_TMP, addItemsTo, createTeam, fetchItems, hook, launch, sleep, windowMatching, type Team } from "./fixtures.ts";

const has = (cmd: string) => spawnSync("/bin/sh", ["-c", `command -v ${cmd}`]).status === 0;
let team: Team;
let app: ElectronApplication;
let main: Page;
let qa: Page;
let sock: string;
let shared: string;
const clipboardText = () => app.evaluate(({ clipboard }) => clipboard.readText());

async function until<T>(fn: () => T | Promise<T>, ok: (v: T) => boolean, timeout = 30_000): Promise<T> {
  const end = Date.now() + timeout;
  let v = await fn();
  while (!ok(v) && Date.now() < end) {
    await sleep(250);
    v = await fn();
  }
  if (!ok(v)) throw new Error(`timed out (last: ${JSON.stringify(v)})`);
  return v;
}

before(async () => {
  const restricted = await generateEd25519("restricted@opw");
  team = await createTeam(PERM.VIEW_ITEMS, (vaultId, ownerId) => {
    const login = newItem("LOGIN", vaultId, ownerId);
    login.title = "Fill Only Site";
    login.sections[0].fields.find((f) => f.purpose === "USERNAME")!.value = "fo-user";
    login.sections[0].fields.find((f) => f.purpose === "PASSWORD")!.value = "FillOnly-Secret-1";
    login.sections[0].fields.push({ id: newId(), type: "otp", label: "one-time password", value: OTP_URI });
    login.websites = [newWebsite("https://fill-only.test")];
    const key = newItem("SSH_KEY", vaultId, ownerId);
    key.title = "Restricted key";
    key.sections[0].fields.find((f) => f.type === "sshKey")!.value = restricted.privateKey;
    return [login, key];
  });
  const mine = await generateEd25519("mine@opw");
  await addItemsTo(team.member, (vaultId, userId) => {
    const key = newItem("SSH_KEY", vaultId, userId);
    key.title = "My key";
    key.sections[0].fields.find((f) => f.type === "sshKey")!.value = mine.privateKey;
    const login = newItem("LOGIN", vaultId, userId);
    login.title = "Personal Site";
    login.sections[0].fields.find((f) => f.purpose === "USERNAME")!.value = "me-personal";
    login.sections[0].fields.find((f) => f.purpose === "PASSWORD")!.value = "Personal-Secret-2";
    login.websites = [newWebsite("https://personal.test")];
    return [key, login] as Item[];
  });
  sock = path.join(mkdtempSync(path.join(os.tmpdir(), "opw-")), "agent.sock");
  shared = path.join(mkdtempSync(path.join(TEST_TMP, "opw-perm-")), "group");
  ({ app } = await launch({ env: { OPENPASSWORD_DESKTOP_TEST_SSH_SOCKET: sock, OPENPASSWORD_DESKTOP_TEST_SSH_APPROVAL: "approve", OPENPASSWORD_DESKTOP_TEST_AUTOFILL_DIR: shared } }));
  const setup = await windowMatching(app, (u) => u.endsWith("/renderer/setup.html"));
  await setup.fill("#server", SERVER);
  await setup.click("#server-go");
  main = await windowMatching(app, (u) => u.startsWith(SERVER));
  await main.waitForURL(/\/signin/, { timeout: 60_000 });
  await main.fill("input[type=email]", team.member.email);
  await main.fill("input[placeholder^=K2]", team.member.secretKey);
  await main.fill("input[autocomplete=current-password]", team.member.password);
  await main.click("button[type=submit]");
  await until(() => hook<{ phase: string }>(app, "vaultState"), (s) => s.phase === "unlocked", 60_000);
  await hook(app, "showQuickAccess");
  qa = await windowMatching(app, (u) => u.endsWith("/renderer/quick-access.html"));
});
after(() => app?.close());

async function select(text: string) {
  await qa.fill("#q", text);
  await qa.waitForFunction((t) => document.querySelector("#list li.sel .title")?.textContent?.toLowerCase().includes(t), text.toLowerCase());
}

test("Quick Access: a fill-only vault's password can't be copied or typed, the username can, Fill works", async () => {
  await select("fill only");
  const pw = qa.locator(".field", { hasText: "password" }).first();
  assert.equal(await pw.locator(".fill-only").count(), 1, "marked fill only");
  assert.equal(await pw.getByRole("button", { name: "Copy" }).count(), 0, "no Copy button");
  assert.equal(await qa.locator(".field", { hasText: "one-time password" }).locator(".fill-only").count(), 1, "the one-time code too");
  await app.evaluate(({ clipboard }) => clipboard.writeText("before"));
  await qa.keyboard.press("ControlOrMeta+Shift+c");
  await qa.waitForFunction(() => /not copy/.test(document.getElementById("status")!.textContent ?? ""));
  assert.equal(await clipboardText(), "before");
  // even calling the main process directly is refused by the vault page
  const itemId = await qa.getAttribute("#list li.sel", "data-id");
  const fieldId = await pw.getAttribute("data-field-id");
  const copied = await qa.evaluate(([i, f]) => (window as unknown as { quickAccess: { copy(a: string, b: string): Promise<{ ok: boolean; error?: string }> } }).quickAccess.copy(i!, f!), [itemId, fieldId] as const);
  assert.equal(copied.ok, false);
  assert.match(copied.error ?? "", /fill this item, but/);
  const typed = await qa.evaluate(([i, f]) => (window as unknown as { quickAccess: { type(a: string, b: string): Promise<{ ok: boolean; error?: string }> } }).quickAccess.type(i!, f!), [itemId, fieldId] as const);
  assert.equal(typed.ok, false);
  assert.equal(await clipboardText(), "before");
  // the username isn't concealed
  await qa.keyboard.press("ControlOrMeta+c");
  await qa.waitForFunction(() => /copied/i.test(document.getElementById("status")!.textContent ?? ""));
  assert.equal(await clipboardText(), "fo-user");
  // filling is what "Fill only" is for
  await qa.keyboard.press("Enter");
  await sleep(500);
  const plan = await hook<{ steps: { stdin?: string }[] }>(app, "lastAutoTypePlan");
  assert.match(plan.steps.map((s) => s.stdin ?? "").join("\n"), /«password»/);
});

test("a vault with full access still copies passwords", async () => {
  await hook(app, "showQuickAccess"); // Fill above closed it (on Linux a hidden window stops rendering)
  await select("personal site");
  await qa.keyboard.press("ControlOrMeta+Shift+c");
  await qa.waitForFunction(() => /Password copied/.test(document.getElementById("status")!.textContent ?? ""));
  assert.equal(await clipboardText(), "Personal-Secret-2");
});

test("save a new login: goes to a vault with Create items (the member's Personal vault)", async () => {
  await qa.keyboard.press("ControlOrMeta+n");
  await qa.waitForSelector("#view-new:not([hidden])");
  await qa.fill("#new-title", "Perm Saved");
  await qa.fill("#new-url", "perm.example");
  await qa.click("#new-save");
  await qa.waitForFunction(() => /Login saved/.test(document.getElementById("status")!.textContent ?? ""), null, { timeout: 20_000 });
  const saved = (await fetchItems(team.member)).find((i) => i.title === "Perm Saved");
  assert.equal(saved?.vaultId, team.member.vaultId);
});

test("SSH agent: keys from a fill-only vault aren't served", { skip: !has("ssh-add") && "no ssh-add" }, async () => {
  await hook(app, "showSettingsWindow");
  const prefs = await windowMatching(app, (u) => u.endsWith("/renderer/settings.html"));
  await prefs.click("#sshAgent");
  await prefs.waitForFunction(() => /Running at/.test(document.getElementById("ssh-status")!.textContent ?? ""));
  const r = spawnSync("ssh-add", ["-L"], { env: { ...process.env, SSH_AUTH_SOCK: sock }, encoding: "utf8" });
  assert.equal(r.status, 0, r.stderr);
  assert.match(r.stdout, /My key/);
  assert.doesNotMatch(r.stdout, /Restricted key/);
});

test("AutoFill: fill-only logins are in the index, marked fill-only; fills are reported as usage", { skip: process.platform !== "darwin" && "macOS only" }, async () => {
  await hook(app, "openSettings");
  await main.locator('button[role=switch][aria-label="AutoFill in other apps"]').click();
  await until(() => existsSync(path.join(shared, "autofill-v1.json")), Boolean);
  await main.keyboard.press("Escape");
  const bin = path.join(path.dirname(shared), "autofill-e2e");
  const native = path.join(APP_DIR, "native/macos");
  execFileSync("xcrun", ["swiftc", "-O", "-o", bin, ...["Crypto.swift", "Passkeys.swift", "TOTP.swift", "Store.swift"].map((f) => path.join(native, "AutoFill", f)), path.join(native, "tests/main.swift")]);
  const out = JSON.parse(execFileSync(bin, ["e2e", shared, "perm.example"], { input: `${team.member.password}\n` }).toString());
  const fo = out.logins.find((l: { title: string }) => l.title === "Fill Only Site");
  assert.ok(fo, "fill-only logins can still be filled");
  assert.equal(fo.fillOnly, true);
  assert.equal(fo.vaultId, team.shared.id);
  assert.equal(out.logins.find((l: { title: string }) => l.title === "Personal Site").fillOnly, false);
});

test("item usage: copies and fills reach the account's reports (no values)", async () => {
  const reports = await until(
    () => team.owner.api.reports().catch(() => ({ itemUsage: undefined }) as Awaited<ReturnType<typeof team.owner.api.reports>>), // idle keep-alive may be reset
    (r) => (r.itemUsage?.byAction.copy ?? 0) >= 2 && (r.itemUsage?.byAction.fill ?? 0) >= 1,
    30_000,
  );
  assert.ok(reports.itemUsage!.topItems.some((t) => t.vaultId === team.shared.id), JSON.stringify(reports.itemUsage));
});
