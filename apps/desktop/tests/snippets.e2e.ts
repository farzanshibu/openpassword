/**
 * Text snippets and one-time password links, in the real app against a real server.
 *
 * No key press is watched or made: tests/fake-snippets.mjs stands in for the macOS helper, so this checks everything
 * around it: when it runs, what it's told, what it's given to type. The matching itself is tested in
 * native/macos/tests/snippets.swift (npm run test:native).
 */
import assert from "node:assert/strict";
import { existsSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import path from "node:path";
import { after, before, test } from "node:test";
import type { ElectronApplication, Page } from "playwright";
import { getOtpField, newItem, snippetsOf, withSnippets, type Item } from "../../../packages/core/src/index.ts";
import { APP_DIR, SERVER, TEST_TMP, addItemsTo, createAccount, fetchItems, hook, launch, sleep, windowMatching, type TestAccount } from "./fixtures.ts";

const SHOTS = process.env.OPENPASSWORD_TEST_SHOTS ?? "";
let a: TestAccount;
let app: ElectronApplication;
let main: Page;
let prefs: Page;
let dir: string;

type Sent = { op: string; shortcuts?: string[]; exclude?: string[]; id?: number; text?: string };
const log = (): Sent[] => (existsSync(path.join(dir, "log")) ? readFileSync(path.join(dir, "log"), "utf8").trim().split("\n").map((l) => JSON.parse(l) as Sent) : []);
const running = async () => (await hook<{ running: boolean }>(app, "snippetHelper")).running;

async function until<T>(what: string, get: () => T | Promise<T>, ok: (v: T) => boolean, ms = 15_000): Promise<T> {
  const end = Date.now() + ms;
  for (;;) {
    const v = await get();
    if (ok(v)) return v;
    if (Date.now() > end) throw new Error(`${what}: ${JSON.stringify(v)}`);
    await sleep(100);
  }
}
const phase = (p: string) => until("phase", () => hook<{ phase: string }>(app, "vaultState"), (s) => s.phase === p, 60_000);
const state = (s: string) => until("snippets", () => hook<{ state: string }>(app, "snippetStatus"), (x) => x.state === s);

/** "types" a shortcut; what the helper is told to do about it */
async function typed(shortcut: string): Promise<Sent> {
  const n = log().length;
  writeFileSync(path.join(dir, "typed"), shortcut);
  return (await until("answer", () => log().slice(n), (l) => l.length > 0))[0];
}

before(async () => {
  dir = mkdtempSync(path.join(TEST_TMP, "opw-snippets-"));
  a = await createAccount();
  const note = (vaultId: string, userId: string, title: string, notes: string, shortcut: string): Item => withSnippets({ ...newItem("SECURE_NOTE", vaultId, userId), title, notes }, [{ shortcut, fieldId: null }]);
  await addItemsTo(a, (v, u) => {
    const login = { ...newItem("LOGIN", v, u), title: "Wi-Fi at work" };
    const password = login.sections[0].fields.find((f) => f.purpose === "PASSWORD")!;
    password.value = "pa{date}ss";
    return [
      note(v, u, "Signature", "Kind regards,\nAlice, {date}", ";sig"),
      withSnippets(login, [{ shortcut: ";wifi", fieldId: password.id }]),
      note(v, u, "First", "one", ";twin"),
      note(v, u, "Second", "two", ";twins"),
      note(v, u, "A template", "text", ";tpl"),
      note(v, u, "Empty", "", ";none"),
    ].map((i) => (i.title === "A template" ? { ...i, template: true } : i));
  });
  ({ app } = await launch({ env: { OPENPASSWORD_DESKTOP_TEST_SNIPPETS: path.join(APP_DIR, "tests/fake-snippets.mjs"), FAKE_SNIPPETS_DIR: dir } }));
  const setup = await windowMatching(app, (u) => u.endsWith("/renderer/setup.html"));
  await setup.fill("#server", SERVER);
  await setup.click("#server-go");
  main = await windowMatching(app, (u) => u.startsWith(SERVER));
  await main.waitForURL(/\/signin/, { timeout: 60_000 });
  await main.fill("input[type=email]", a.email);
  await main.fill("input[placeholder^=K2]", a.secretKey);
  await main.fill("input[autocomplete=current-password]", a.password);
  await main.click("button[type=submit]");
  await phase("unlocked");
  await hook(app, "showSettingsWindow");
  prefs = await windowMatching(app, (u) => u.endsWith("/renderer/settings.html"));
  await prefs.waitForSelector("#snippets");
});
after(async () => {
  await app?.close();
});

test("off by default, and the vault page can't turn it on", async () => {
  assert.equal(await prefs.getAttribute("#snippets", "aria-checked"), "false");
  await main.evaluate(() => (window as unknown as { openPasswordDesktop: { settings: { set(p: unknown): Promise<unknown> } } }).openPasswordDesktop.settings.set({ snippets: true, snippetsShared: true }));
  assert.equal((await hook<{ snippets: boolean }>(app, "settings")).snippets, false);
  assert.deepEqual(await hook(app, "snippetHelper"), { running: false, starts: 0 });
});

test("turned on in Desktop Settings: the helper gets the working shortcuts, and none of the texts", async () => {
  await prefs.click("#snippets");
  await state("on");
  const [set] = await until("set", log, (l) => l.length > 0);
  assert.equal(set.op, "set");
  assert.deepEqual([...set.shortcuts!].sort(), [";sig", ";wifi"], "not the clashing, empty or template ones");
  assert.ok(set.exclude!.includes("com.bitwarden.desktop") && set.exclude!.includes("org.openpassword.desktop"));
  assert.ok(!/regards|pa\{date\}ss|Signature/.test(readFileSync(path.join(dir, "log"), "utf8")));
  const rows = await until("list", () => prefs.locator("#snippets-list .key").allTextContents(), (r) => r.length === 5);
  assert.ok(rows.some((r) => /;twins.*starts or ends the same way/.test(r)) && rows.some((r) => /;none.*no text/.test(r)) && !rows.some((r) => /;tpl/.test(r)), rows.join("\n"));
  if (SHOTS) {
    await prefs.locator("#snippets").scrollIntoViewIfNeeded();
    await prefs.screenshot({ path: path.join(SHOTS, "desktop-settings-snippets.png") });
  }
});

test("a typed shortcut gets its text: placeholders filled in notes, passwords as they are", async () => {
  const sig = await typed(";sig");
  assert.equal(sig.op, "type");
  assert.match(sig.text!, /^Kind regards,\nAlice, .*\d/);
  assert.ok(!sig.text!.includes("{date}"));
  assert.equal((await typed(";wifi")).text, "pa{date}ss");
  assert.equal((await typed(";twin")).op, "cancel", "a shortcut that doesn't work types nothing");
});

test("an app can be left out", { skip: process.platform !== "darwin" && "macOS only" }, async () => {
  const n = log().length;
  await hook(app, "addSnippetApp", "/System/Applications/Utilities/Terminal.app");
  const [set] = await until("set", () => log().slice(n), (l) => l.length > 0);
  assert.ok(set.exclude!.includes("com.apple.Terminal"));
  await prefs.waitForFunction(() => /Terminal/.test(document.getElementById("snippets-apps")!.textContent ?? ""));
  await assert.rejects(hook(app, "addSnippetApp", "/System/Applications"), /isn't an app/);
});

test("the item editor: a shortcut is refused when it's too short or taken, saved otherwise, and works at once", { skip: process.platform !== "darwin" && "the page offers it on macOS" }, async () => {
  await main.getByText("Travel Visa").first().click();
  await main.getByRole("button", { name: "Edit", exact: true }).first().click();
  await main.getByRole("button", { name: "add text snippet" }).click();
  const box = main.getByTestId("snippets").getByLabel("Shortcut");
  const bad = async (value: string, why: RegExp) => {
    await box.fill(value);
    await until(value, () => main.getByTestId("snippets").textContent(), (s) => why.test(s ?? ""));
  };
  await bad(";v", /at least 3 characters/);
  await bad("visa", /Start with a sign/);
  await bad(";sig", /Signature.*uses ;sig/);
  if (SHOTS) await main.screenshot({ path: path.join(SHOTS, "web-snippet-editor.png") });
  await box.fill(";visa");
  const n = log().length;
  await main.getByRole("button", { name: "Save", exact: true }).click();
  await until("set", () => log().slice(n), (l) => l.some((x) => x.shortcuts?.includes(";visa")));
  const saved = (await fetchItems(a)).find((i) => i.title === "Travel Visa")!;
  assert.deepEqual(snippetsOf(saved).map((s) => s.shortcut), [";visa"]);
  assert.match((await typed(";visa")).text ?? "", /\S/);
});

test("locking ends the helper at once; unlocking starts it again; off means off", async () => {
  assert.equal(await running(), true);
  await hook(app, "lockNow", "tray");
  assert.equal(await running(), false);
  await phase("locked");
  await state("locked");
  await main.fill("input[aria-label=Password]", a.password);
  await main.click("button[type=submit]");
  await phase("unlocked");
  await state("on");
  await prefs.click("#snippets");
  await state("off");
  assert.equal(await running(), false);
});

const link = (account: string, secret = "GEZDGNBVGY3TQOJQ") => `apple-otpauth://totp/Gitforge:${account}?secret=${secret}&issuer=Gitforge`;
const otpOf = async (id: string) => getOtpField((await fetchItems(a)).find((i) => i.id === id)!)?.value;

test("a one-time password link asks for the login, saves there, and warns before replacing a code", async () => {
  const git = (await fetchItems(a)).find((i) => i.title === "Gitforge")!;
  await hook(app, "handleDeepLink", link("bob"));
  const dialog = main.getByTestId("add-code");
  await dialog.waitFor();
  assert.match((await dialog.textContent()) ?? "", /Gitforge · bob.*Suggested.*Gitforge/s);
  if (SHOTS) await main.screenshot({ path: path.join(SHOTS, "web-add-code.png") });
  assert.equal(await otpOf(git.id), undefined, "nothing is saved before the choice");
  await dialog.getByRole("button", { name: /Gitforge/ }).first().click();
  await dialog.waitFor({ state: "detached" });
  await until("saved", () => otpOf(git.id), (v) => /^otpauth:\/\/.*GEZDGNBVGY3TQOJQ/.test(v ?? ""));

  await hook(app, "handleDeepLink", link("bob", "MFRGGZDFMZTWQ2LK"));
  await dialog.waitFor();
  await dialog.getByRole("button", { name: /Gitforge/ }).first().click();
  await main.getByText("Replace the one-time password?").waitFor();
  assert.match((await otpOf(git.id)) ?? "", /GEZDGNBVGY3TQOJQ/, "not before it's confirmed");
  await main.getByRole("button", { name: "Replace", exact: true }).click();
  await until("replaced", () => otpOf(git.id), (v) => /MFRGGZDFMZTWQ2LK/.test(v ?? ""));
});

test("a link opened while locked waits for the unlock", async () => {
  await hook(app, "lockNow", "tray");
  await phase("locked");
  await hook(app, "handleDeepLink", link("carol"));
  assert.equal(await hook(app, "codeLinkWaiting"), true);
  assert.equal(await main.getByTestId("add-code").count(), 0);
  await main.fill("input[aria-label=Password]", a.password);
  await main.click("button[type=submit]");
  await main.getByTestId("add-code").waitFor();
  assert.equal(await hook(app, "codeLinkWaiting"), false);
  // into a new login
  await main.getByTestId("add-code").getByRole("button", { name: "New Login" }).click();
  await until("draft", () => main.evaluate(() => [...document.querySelectorAll("input")].map((i) => i.value)), (v) => v.includes("carol") && v.includes("Gitforge"));
});
