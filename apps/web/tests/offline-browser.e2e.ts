/**
 * Offline changes in a real browser: sign in, go offline, change items (edit, favorite, new item, Recently Deleted),
 * reload while offline and unlock the device's copy, change some of the same items on "another device", go back
 * online and check what the server ends up with: every change synced, the conflicting one kept as a copy.
 *
 *   node --experimental-strip-types --no-warnings tests/offline-browser.e2e.ts http://127.0.0.1:3000 [path/to/.data] [screenshot dir]
 *
 * Needs a production build (the service worker loads the app offline). Uses Playwright's Chromium (CHROME_CHANNEL
 * to use an installed Chrome instead).
 */
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { chromium, type Page } from "playwright";
import { ApiClient, KeyRing, applySync, createAccountMaterial, decryptItem, encryptItem, generateSecretKey, newItem, newVaultRecord, type Item } from "../../../packages/core/src/index.ts";

const BASE = process.argv[2] ?? "http://127.0.0.1:3000";
const DATA = process.argv[3] ?? path.join(process.cwd(), ".data");
const SHOTS = process.argv[4];
const run = Date.now().toString(36);
let passed = 0;
const step = async (name: string, fn: () => Promise<void>) => {
  await fn();
  passed++;
  console.log(`  ✓ ${name}`);
};

const lastMail = (to: string) => {
  const dir = path.join(DATA, "outbox");
  const f = fs.readdirSync(dir).filter((n) => n.includes(to.replace(/[^a-z0-9@.]/gi, "_"))).sort().at(-1)!;
  return fs.readFileSync(path.join(dir, f), "utf8");
};

async function signup() {
  const email = `offline-${run}@example.com`;
  const password = "a long offline passphrase";
  const api = new ApiClient({ baseUrl: BASE });
  const { verificationId } = await api.signupEmail(email);
  const emailToken = (await api.signupEmailVerify(verificationId, lastMail(email).match(/^\d{6}$/m)![0])).emailToken;
  const secretKey = generateSecretKey();
  const m = await createAccountMaterial(email, password, secretKey);
  const personal = await newVaultRecord({ name: "Personal", description: "", icon: "personal", color: "#4f7cff" }, "personal", m.keys.publicKey);
  const s = await api.signup({
    account: { name: "Offline", type: "individual" },
    user: { name: "Offline Tester", email },
    salt: m.salt,
    iterations: m.iterations,
    verifier: m.verifier,
    keyset: m.keyset,
    vault: { id: personal.record.id, encAttrs: personal.record.encAttrs, encVaultKey: personal.record.encVaultKey },
    deviceName: "other device",
    emailToken,
  });
  api.token = s.token;
  const key = personal.key;
  /** "another device": saves through the API */
  const save = async (it: Item): Promise<Item> => ({ ...it, version: (await api.putItem(it.id, { vaultId: it.vaultId, ...(await encryptItem(key, it)), baseVersion: it.version })).version });
  const items = async () => (await applySync(new KeyRing(m.keys), await api.sync(), {}, true)).items;
  return { api, email, password, secretKey, vaultId: personal.record.id, key, save, items };
}

const shot = async (page: Page, name: string) => {
  if (SHOTS) await page.screenshot({ path: path.join(SHOTS, `${name}.png`) });
};

/** The account's queue of offline changes in IndexedDB, as stored (JSON). */
const storedOutbox = (page: Page) =>
  page.evaluate(
    () =>
      new Promise<string>((resolve) => {
        const r = indexedDB.open("opw-offline");
        r.onsuccess = () => {
          try {
            const q = r.result.transaction("outbox").objectStore("outbox").getAll();
            q.onsuccess = () => resolve(JSON.stringify(q.result));
            q.onerror = () => resolve("[]");
          } catch {
            resolve("[]");
          }
        };
        r.onerror = () => resolve("[]");
      }),
  );

const row = (page: Page, title: string) => page.locator("[data-item-row]", { hasText: title }).first();

async function waitFor<T>(fn: () => Promise<T>, ok: (v: T) => boolean, ms = 30_000): Promise<T> {
  const until = Date.now() + ms;
  for (;;) {
    const v = await fn();
    if (ok(v)) return v;
    if (Date.now() > until) throw new Error(`timed out; last value ${JSON.stringify(v)}`);
    await new Promise((r) => setTimeout(r, 250));
  }
}

const a = await signup();
const bank = await a.save({ ...newItem("LOGIN", a.vaultId), title: "Bank" });
const router = await a.save({ ...newItem("LOGIN", a.vaultId), title: "Router" });
let conflict = await a.save({ ...newItem("LOGIN", a.vaultId), title: "Conflict me" });
const oldNote = await a.save({ ...newItem("SECURE_NOTE", a.vaultId), title: "Old note" });

const browser = await chromium.launch({ headless: true, ...(process.env.CHROME_CHANNEL ? { channel: process.env.CHROME_CHANNEL } : {}) });
const context = await browser.newContext({ viewport: { width: 1280, height: 820 } });
const page = await context.newPage();
page.on("pageerror", (e) => console.log("    page error:", e.message));

try {
  await step("online: sign in; the service worker caches the app and an offline copy is saved", async () => {
    await page.goto(`${BASE}/signin`);
    await page.fill("input[type=email]", a.email);
    await page.fill("input[placeholder^=K2]", a.secretKey);
    await page.fill("input[autocomplete=current-password]", a.password);
    await page.click("button[type=submit]");
    await row(page, "Bank").waitFor({ timeout: 60_000 });
    const cached = () => page.evaluate(async () => ({ controlled: !!navigator.serviceWorker.controller, app: !!(await caches.match("/app")) }));
    await waitFor(cached, (v) => v.controlled && v.app, 20_000).catch(async () => {
      await page.reload(); // the worker takes control from the next load
      await waitFor(cached, (v) => v.controlled && v.app, 30_000);
    });
    await waitFor(
      () =>
        page.evaluate(async () => {
          const shell = await caches.match("/app");
          const urls = shell ? [...new Set((await shell.text()).match(/\/_next\/static\/[^"'\s)\\<>]+/g) ?? [])] : [];
          return urls.length > 0 && (await Promise.all(urls.map((u) => caches.match(u)))).every(Boolean);
        }),
      Boolean,
      60_000,
    );
    // after the reload above the app may be locked again
    if (await page.locator("input[aria-label=Password]").isVisible().catch(() => false)) {
      await page.fill("input[aria-label=Password]", a.password);
      await page.click("button[type=submit]");
    }
    await row(page, "Bank").waitFor({ timeout: 60_000 });
    await waitFor(
      () => page.evaluate(() => new Promise<number>((res) => { const r = indexedDB.open("opw-offline"); r.onsuccess = () => { const c = r.result.transaction("copies").objectStore("copies").count(); c.onsuccess = () => res(c.result); }; r.onerror = () => res(0); })),
      (n) => n > 0,
    );
  });

  await context.setOffline(true);

  await step("offline: edit, favorite, new item, Recently Deleted — kept on the device, shown right away, marked “Waiting to sync”", async () => {
    // edit (the first save notices the connection is gone and keeps the change)
    await row(page, "Bank").click();
    await page.getByRole("button", { name: "Edit", exact: true }).click();
    await page.fill("input[aria-label=Title]", "Bank (offline)");
    await page.getByRole("button", { name: "Save", exact: true }).click();
    await row(page, "Bank (offline)").waitFor();
    await page.getByText("You're offline.").waitFor({ timeout: 30_000 });
    await page.getByText("Waiting to sync").first().waitFor();
    // favorite
    await row(page, "Router").click();
    await page.getByRole("button", { name: "Add to Favorites" }).click();
    await page.getByRole("button", { name: "Remove from Favorites" }).waitFor();
    // a conflicting edit (the other device changes the same title below)
    await row(page, "Conflict me").click();
    await page.getByRole("button", { name: "Edit", exact: true }).click();
    await page.fill("input[aria-label=Title]", "Conflict me (mine)");
    await page.getByRole("button", { name: "Save", exact: true }).click();
    await row(page, "Conflict me (mine)").waitFor();
    // a new item
    await page.getByRole("button", { name: "New Item" }).click();
    await page.getByRole("dialog").getByText("Login", { exact: true }).first().click();
    await page.fill("input[aria-label=Title]", "Made offline");
    await page.getByRole("button", { name: "Save", exact: true }).click();
    await row(page, "Made offline").waitFor();
    // Recently Deleted
    await row(page, "Old note").click({ button: "right" });
    await page.getByRole("menuitem", { name: /^Delete/ }).click();
    await row(page, "Old note").waitFor({ state: "detached" });
    await shot(page, "1-offline-changes");
    const stored = await storedOutbox(page);
    assert.equal(JSON.parse(stored)[0].entries.length, 5);
    for (const plain of ["Bank (offline)", "Made offline", "Conflict me (mine)", "Router", "Old note"]) assert.ok(!stored.includes(plain), `“${plain}” isn't stored in the clear`);
  });

  await step("offline: a reload unlocks the device's copy with the changes still there", async () => {
    await page.reload();
    await page.locator("input[aria-label=Password]").waitFor({ timeout: 30_000 });
    await page.fill("input[aria-label=Password]", a.password);
    await page.click("button[type=submit]");
    await row(page, "Bank (offline)").waitFor({ timeout: 60_000 });
    await row(page, "Made offline").waitFor();
    await row(page, "Conflict me (mine)").waitFor();
    assert.equal(await row(page, "Old note").count(), 0);
    assert.equal(await page.locator("[data-item-row] >> text=Waiting to sync").count(), 4, "4 in All Items (the 5th is in Recently Deleted)");
    await page.getByText("Changes you make are kept on this device").waitFor();
    await shot(page, "2-offline-after-reload");
  });

  await step("meanwhile, another device changes the same title and another field", async () => {
    conflict = await a.save({ ...conflict, title: "Conflict me (theirs)", updatedAt: Date.now() });
    await a.save({ ...router, notes: "set on the phone", updatedAt: Date.now() });
  });

  await step("back online: everything syncs in order; the conflicting edit is kept as a copy and the person is told", async () => {
    await context.setOffline(false);
    await page.getByText(/Both versions were kept/).waitFor({ timeout: 60_000 });
    await shot(page, "3-back-online");
    await waitFor(() => page.locator("[data-item-row] >> text=Waiting to sync").count(), (n) => n === 0, 30_000);
    await waitFor(() => storedOutbox(page), (s) => s === "[]");
    const items = Object.values(await a.items());
    const byTitle = (t: string) => items.filter((i) => i.title === t);
    assert.equal(byTitle("Bank (offline)").length, 1);
    assert.equal(byTitle("Made offline").length, 1);
    const r = items.find((i) => i.id === router.id)!;
    assert.deepEqual([r.favorite, r.notes], [true, "set on the phone"], "favorite (here) and notes (there) both kept");
    assert.ok(items.find((i) => i.id === oldNote.id)?.trashedAt, "in Recently Deleted");
    assert.equal(items.find((i) => i.id === conflict.id)?.title, "Conflict me (theirs)");
    assert.equal(byTitle("Conflict me (mine) (conflicted copy)").length, 1);
    await row(page, "Conflict me (mine) (conflicted copy)").waitFor();
    // the server's records decrypt with the vault key, as for any other save
    const rec = (await a.api.sync()).items.find((i) => i.id === bank.id)!;
    assert.equal((await decryptItem(a.key, rec)).title, "Bank (offline)");
    await shot(page, "4-synced");
  });
} finally {
  await browser.close();
}
console.log(`${passed} offline browser steps passed`);
