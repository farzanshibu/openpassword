/**
 * The popup in a real browser, against a real server: creating and editing items (with history, attachments, moving
 * between vaults, values the popup doesn't have), drafts, large type, the generator's history, sites' password rules,
 * breach checks (answered by this test, nothing is looked up), recently opened items, tags and keyboard shortcuts.
 *
 *   npm run build -w @openpassword/extension
 *   node --experimental-strip-types --no-warnings apps/extension/tests/popup.e2e.ts --server http://127.0.0.1:3000 --data path/to/.data [--dist dir] [--shots dir]
 *
 * Uses Playwright's Chromium with a throwaway profile (branded Chrome doesn't load unpacked extensions any more).
 */
process.env.PW_EXPERIMENTAL_SERVICE_WORKER_NETWORK_EVENTS = "1"; // the breach lookups are the service worker's
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import { createRequire } from "node:module";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { chromium, type Page } from "playwright";
import { unattended } from "./unattended.ts";
import {
  ApiClient,
  CATEGORIES,
  allFields,
  createAccountMaterial,
  decryptFile,
  decryptItem,
  encryptItem,
  generateSecretKey,
  getPassword,
  newItem,
  newVaultRecord,
  newWebsite,
  parsePasswordRules,
  satisfiesRules,
  type Item,
} from "../../../packages/core/src/index.ts";

const arg = (n: string) => (process.argv.includes(`--${n}`) ? process.argv[process.argv.indexOf(`--${n}`) + 1] : undefined);
const BASE = arg("server") ?? "http://127.0.0.1:3000";
const DATA = arg("data") ?? path.join(process.cwd(), ".data");
const SHOTS = arg("shots");
const DIST = unattended(path.resolve(arg("dist") ?? path.join(path.dirname(fileURLToPath(import.meta.url)), "../dist")));
let passed = 0;
const step = async (name: string, fn: () => Promise<void>) => {
  await fn();
  passed++;
  console.log(`  ✓ ${name}`);
};
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
async function until<T>(what: string, fn: () => Promise<T> | T, ms = 12_000): Promise<NonNullable<T>> {
  const end = Date.now() + ms;
  for (;;) {
    const v = await fn();
    if (v) return v as NonNullable<T>;
    if (Date.now() > end) throw new Error(`timed out: ${what}`);
    await sleep(150);
  }
}

// ───────────── test sites ─────────────

const OTP = "otpauth://totp/Shop:erin?secret=JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP&issuer=Shop";
const RULES = "minlength: 9; maxlength: 13; required: upper; required: digit; required: [*]; allowed: lower; max-consecutive: 1";
const QRCode = createRequire(import.meta.url)("qrcode") as { toDataURL(text: string, o: object): Promise<string> };
const PAGES: Record<string, string> = {
  "/signup": `<form method="post" action="/done"><input name="username" autocomplete="username"><input type="password" name="password" autocomplete="new-password" passwordrules="${RULES}"><button>Sign up</button></form>`,
  "/qr": `<h1>Set up your authenticator app</h1><p>Some text beside it</p><img src="${await QRCode.toDataURL(OTP, { width: 220 })}">`,
};
const server = http.createServer((req, res) => {
  res.setHeader("content-type", "text/html; charset=utf-8");
  res.end(`<!doctype html><title>test</title>${PAGES[new URL(req.url ?? "/", "http://x").pathname] ?? "<h1>Home</h1>"}`);
});
const PORT = await new Promise<number>((r) => server.listen(0, "127.0.0.1", () => r((server.address() as { port: number }).port)));
const at = (host: string, p: string) => `http://${host}.localhost:${PORT}${p}`;

// ───────────── an account with two vaults ─────────────

const email = `popup-${Date.now().toString(36)}@example.com`;
const password = "a long popup passphrase";
const secretKey = generateSecretKey();
const LEAKED = "leaked-Password-1";
const api = new ApiClient({ baseUrl: BASE });
const { verificationId } = await api.signupEmail(email);
const box = path.join(DATA, "outbox");
const mail = fs.readdirSync(box).filter((n) => n.includes(email.replace(/[^a-z0-9@.]/gi, "_"))).sort().at(-1)!;
const emailToken = (await api.signupEmailVerify(verificationId, fs.readFileSync(path.join(box, mail), "utf8").match(/^\d{6}$/m)![0])).emailToken;
const m = await createAccountMaterial(email, password, secretKey);
const personal = await newVaultRecord({ name: "Personal", description: "", icon: "personal", color: "#4f7cff" }, "personal", m.keys.publicKey);
api.token = (
  await api.signup({
    account: { name: "Popup", type: "family" },
    user: { name: "Popup Tester", email },
    salt: m.salt,
    iterations: m.iterations,
    verifier: m.verifier,
    keyset: m.keyset,
    vault: { id: personal.record.id, encAttrs: personal.record.encAttrs, encVaultKey: personal.record.encVaultKey },
    deviceName: "test",
    emailToken,
  })
).token;
const work = await newVaultRecord({ name: "Work projects", description: "", icon: "vault", color: "#30a46c" }, "shared", m.keys.publicKey);
await api.createVault(work.record);
const keys = new Map([[personal.record.id, personal.key], [work.record.id, work.key]]);

async function put(i: Item) {
  const cur = (await api.sync()).items.find((r) => r.id === i.id);
  await api.putItem(i.id, { vaultId: i.vaultId, ...(await encryptItem(keys.get(i.vaultId)!, i)), baseVersion: cur?.version ?? 0 });
  return i;
}
async function login(title: string, user: string, pw: string, url: string, more?: (i: Item) => void) {
  const i = newItem("LOGIN", personal.record.id);
  i.title = title;
  for (const f of i.sections[0].fields) f.value = f.purpose === "USERNAME" ? user : f.purpose === "PASSWORD" ? pw : f.value;
  i.websites = [newWebsite(url)];
  more?.(i);
  return put(i);
}
const shop = await login("Shop", "alice", "correct-Horse-battery-7", at("shop", "/login"), (i) => {
  i.tags = ["Work/Clients"];
  i.locations = [{ id: "loc", name: "Head office", lat: 48.8584, lng: 2.2945 }];
  i.sections[0].fields.push({
    id: "pk1",
    type: "passkey",
    label: "passkey",
    value: "",
    passkey: { credentialId: "Y3JlZA", rpId: "shop.localhost", rpName: "Shop", userHandle: "dQ", userName: "alice", userDisplayName: "Alice", privateKeyJwk: { kty: "EC", crv: "P-256", d: "the-private-part" }, publicKeyCose: "", signCount: 0, createdAt: 1, hmac: { uv: "dXYtc2VjcmV0", noUv: "bm8tdXYtc2VjcmV0" } },
  });
});
await login("Leaky", "bob", LEAKED, "https://leaky.example");
await login("Archive me", "carol", "carols-Password-1234", "https://old.example");
const template = newItem("SERVER", work.record.id);
template.template = true;
template.title = "Rack server";
template.tags = ["Infrastructure"];
template.sections[0].fields[0].value = "rack.example";
template.websites = [newWebsite(at("shop", "/login"))];
await put(template);
await login("Zebra", "zoe", "zoes-Password-1234", "https://zebra.example");

/** what the server has, decrypted */
async function stored(): Promise<Item[]> {
  const r = await api.sync();
  return Promise.all(r.items.filter((i) => !i.deleted).map((i) => decryptItem(keys.get(i.vaultId)!, i)));
}
const find = async (title: string) => (await stored()).find((i) => i.title === title);

// ───────────── the browser ─────────────

const profile = fs.mkdtempSync(path.join(os.tmpdir(), "opw-popup-"));
const context = await chromium.launchPersistentContext(profile, {
  channel: "chromium",
  headless: true,
  viewport: { width: 680, height: 540 }, // the popup's size
  chromiumSandbox: true,
  permissions: ["clipboard-read", "clipboard-write"],
  args: [`--disable-extensions-except=${DIST}`, `--load-extension=${DIST}`],
});
const lookups: string[] = [];
await context.route("https://api.pwnedpasswords.com/**", (route) => {
  lookups.push(route.request().url());
  const suffix = createHash("sha1").update(LEAKED).digest("hex").toUpperCase().slice(5);
  return route.fulfill({ body: `0018A45C4D1DEF81644B54AB7F969B88D65:3\r\n${suffix}:4711\r\nFFFFF00000FFFFF00000FFFFF00000FFFFF:0`, headers: { "access-control-allow-origin": "*" } });
});
await context.route("**/api/watchtower/breaches", (route) =>
  route.fulfill({ json: [{ domain: "leaky.example", name: "Leaky", title: "Leaky Inc", breachDate: "2031-01-02", addedDate: "2099-01-01T00:00:00Z" }] }),
);
const worker = context.serviceWorkers()[0] ?? (await context.waitForEvent("serviceworker"));
const ID = new URL(worker.url()).host;
const errors: string[] = [];
context.on("page", (p) => p.on("pageerror", (e) => errors.push(`${p.url()}: ${e.message}`)));

const open = async (url: string) => {
  const p = await context.newPage();
  await p.goto(url);
  return p;
};
const tabId = (page: Page) => worker.evaluate(async (u) => (await chrome.tabs.query({})).find((t) => t.url === u)!.id!, page.url());
const popup = async (page?: Page) => {
  const p = await open(`chrome-extension://${ID}/popup.html${page ? `?tab=${await tabId(page)}` : ""}`);
  await p.locator('input[aria-label="Search"], #pw').first().waitFor();
  return p;
};
/** a message to the background, as the popup sends it */
const say = (p: Page, msg: object) => p.evaluate((x) => chrome.runtime.sendMessage(x), msg) as Promise<{ ok: boolean; data: never; error?: string; code?: string }>;
const setting = async (settings: object) => {
  const p = await popup();
  await say(p, { type: "saveSettings", settings });
  await p.close();
};
const shot = async (p: Page, n: string) => {
  if (!SHOTS) return;
  for (const colorScheme of ["light", "dark"] as const) {
    await p.emulateMedia({ colorScheme });
    await sleep(350); // let animations finish
    await p.screenshot({ path: path.join(SHOTS, `${n}-${colorScheme}.png`) });
  }
  await p.emulateMedia({ colorScheme: "light" });
};
const field = (p: Page, label: string) => p.locator(`#editor [data-field="${label}"] .ed-in`).first();
const save = async (p: Page) => {
  await p.locator("#save-item").click();
  await p.locator("#editor").waitFor({ state: "detached" });
};
const search = (p: Page) => p.locator('input[aria-label="Search"]');
const choose = async (p: Page, title: string) => {
  await search(p).fill(`"${title}"`);
  await p.locator(".detail-head .title", { hasText: title }).waitFor();
};
const pasteboard = (p: Page) => p.evaluate(() => navigator.clipboard.readText());
const MOD = process.platform === "darwin" ? "Meta" : "Control";

try {
  await step("sign in", async () => {
    const p = await popup().catch(() => null);
    const q = p ?? (await open(`chrome-extension://${ID}/popup.html`));
    await q.fill("#server", BASE);
    await q.fill("#email", email);
    await q.fill("#sk", secretKey);
    await q.fill("#pw", password);
    await q.click("#signin");
    await q.getByText("Shop").first().waitFor({ timeout: 40_000 });
    await q.close();
  });

  await step("a new login from a page: website filled in, generated password, extra field, tag, notes", async () => {
    const page = await open(at("signup", "/signup"));
    const p = await popup(page);
    await p.locator("#new-item").click();
    await shot(p, "picker");
    assert.equal(await p.locator("#categories button").first().getAttribute("data-category"), "LOGIN", "used most");
    await p.locator('[data-category="LOGIN"]').click();
    assert.equal(await p.getByLabel("Title", { exact: true }).inputValue(), "signup.localhost");
    assert.equal(await p.locator("[data-website] input[type=url]").inputValue(), at("signup", "").replace(/\/$/, ""));
    await p.getByLabel("Title", { exact: true }).fill("Signup");
    await field(p, "username").fill("erin");
    await p.getByRole("button", { name: "Generate password" }).click();
    await p.getByText("Fits signup.localhost's rules").waitFor();
    await shot(p, "editor-generator");
    await p.locator("#gen-use").click();
    const pw = await field(p, "password").inputValue();
    assert.ok(satisfiesRules(pw, parsePasswordRules(RULES)!), pw);
    await p.getByRole("button", { name: "add more" }).click();
    await shot(p, "editor-add-more");
    await p.getByRole("menuitem", { name: "Phone" }).click();
    await field(p, "phone").fill("+1 555 0100");
    await p.getByRole("button", { name: "Autofill behavior" }).click();
    await p.getByRole("menuitem", { name: /Never fill/ }).click();
    await p.getByLabel("Add a tag").fill("work");
    await p.locator(".ed-suggest").getByText("Work/Clients").click();
    await p.getByLabel("Notes").fill("a note");
    await p.getByRole("button", { name: "Favorite" }).click();
    await shot(p, "editor-new");
    await save(p);
    await p.locator(".detail-head .title", { hasText: "Signup" }).waitFor();
    const i = await until("the saved item", () => find("Signup"));
    assert.deepEqual([i.category, i.vaultId, i.favorite, i.tags, i.notes], ["LOGIN", personal.record.id, true, ["Work/Clients"], "a note"]);
    assert.deepEqual(allFields(i).map((f) => [f.label, f.value]), [["username", "erin"], ["password", pw], ["phone", "+1 555 0100"]]);
    assert.equal(i.websites[0].autofill, "never");
    assert.equal(i.history.length, 0);
    assert.deepEqual((await say(p, { type: "drafts", op: "list" })).data, { drafts: [] }, "no draft left");
    await p.close();
    await page.close();
  });

  await step("editing keeps history, the passkey's private key and what the editor doesn't show", async () => {
    const p = await popup();
    await choose(p, "Shop");
    await p.keyboard.press(`${MOD}+e`);
    await shot(p, "editor-edit");
    await p.locator("[data-places]").getByText("Head office").waitFor();
    await field(p, "password").fill("a-New-password-8");
    await p.keyboard.press(`${MOD}+s`);
    await p.locator("#editor").waitFor({ state: "detached" });
    const i = (await find("Shop"))!;
    assert.equal(getPassword(i), "a-New-password-8");
    assert.equal(i.history.length, 1);
    assert.equal(getPassword(i.history[0].snapshot), "correct-Horse-battery-7");
    assert.equal(allFields(i).find((f) => f.id === "pk1")!.passkey!.privateKeyJwk.d, "the-private-part");
    assert.deepEqual(allFields(i).find((f) => f.id === "pk1")!.passkey!.hmac, { uv: "dXYtc2VjcmV0", noUv: "bm8tdXYtc2VjcmV0" });
    assert.equal(i.locations![0].name, "Head office");
    // saving again without a change adds nothing
    await p.keyboard.press(`${MOD}+e`);
    await p.locator("#save-item").click();
    await p.locator("#editor").waitFor({ state: "detached" });
    assert.equal((await find("Shop"))!.version, i.version);
    await p.close();
  });

  await step("placeholders for hidden values are never saved", async () => {
    const p = await popup();
    const r = await p.evaluate(async (id) => {
      const { data } = await chrome.runtime.sendMessage({ type: "items" });
      const initial = data.items.find((i: { id: string }) => i.id === id);
      const item = structuredClone(initial);
      item.notes = "changed without seeing the password";
      for (const f of item.sections[0].fields) if (f.type === "concealed") f.value = "••••••••";
      return chrome.runtime.sendMessage({ type: "saveItem", draft: { mode: "edit", item, initial, vaultId: item.vaultId } });
    }, shop.id);
    assert.equal(r.ok, true, r.error);
    const i = (await find("Shop"))!;
    assert.equal(i.notes, "changed without seeing the password");
    assert.equal(getPassword(i), "a-New-password-8");
    await p.close();
  });

  await step("an item changed elsewhere meanwhile: asks before replacing it, and keeps both", async () => {
    const p = await popup();
    await choose(p, "Zebra");
    await p.locator("#edit-item").click();
    await field(p, "username").fill("mine");
    const theirs = (await find("Zebra"))!;
    theirs.sections[0].fields[0].value = "theirs";
    await put(theirs);
    await p.locator("#save-item").click();
    await p.getByRole("alert").getByText("changed on another device").waitFor();
    await shot(p, "editor-conflict");
    assert.equal(allFields((await find("Zebra"))!)[0].value, "theirs");
    await p.getByRole("button", { name: "Save anyway" }).click();
    await p.locator("#editor").waitFor({ state: "detached" });
    const i = (await find("Zebra"))!;
    assert.equal(allFields(i)[0].value, "mine");
    assert.equal(allFields(i.history[0].snapshot)[0].value, "theirs");
    await p.close();
  });

  await step("an unsaved draft survives the popup closing, stays off the disk, and goes on locking", async () => {
    const p = await popup();
    await p.keyboard.press(`${MOD}+n`);
    await p.locator('[data-category="SERVER"]').click();
    await p.getByLabel("Title", { exact: true }).fill("Half-finished");
    await p.locator('#editor [data-field="password"] .ed-in').first().fill("draft-secret-42");
    await sleep(500);
    await p.close();
    const q = await popup();
    await q.locator(".draft-bar").getByText("Half-finished").waitFor();
    await shot(q, "draft-offered");
    const disk = await worker.evaluate(async () => JSON.stringify(await chrome.storage.local.get(null)));
    assert.ok(!/draft-secret-42|Half-finished/.test(disk));
    await q.locator("#draft-continue").click();
    assert.equal(await q.locator('#editor [data-field="password"] .ed-in').first().inputValue(), "draft-secret-42");
    // editing something else doesn't lose it
    await q.close();
    const r = await popup();
    await choose(r, "Leaky");
    await r.keyboard.press(`${MOD}+e`);
    await sleep(500);
    await r.getByRole("button", { name: "Cancel" }).click();
    await r.locator(".draft-bar").getByText("Half-finished").waitFor();
    // in a window of its own
    await r.locator("#draft-continue").click();
    const opened = context.waitForEvent("page");
    await r.locator("#own-window").click();
    const w = await opened;
    await w.locator("#editor").waitFor();
    assert.equal(await w.getByLabel("Title", { exact: true }).inputValue(), "Half-finished");
    await w.setViewportSize({ width: 480, height: 660 });
    await shot(w, "editor-window");
    // locking empties it, wherever it's shown
    const x = await popup();
    await say(x, { type: "lock" });
    await w.locator("#pw").waitFor();
    assert.equal(await w.locator("#editor").count(), 0);
    const left = await worker.evaluate(async () => JSON.stringify(await chrome.storage.session.get(null)));
    assert.ok(!/draft-secret-42|Half-finished/.test(left));
    await w.close();
    await x.locator("#pw").waitFor();
    await x.fill("#pw", password);
    await x.keyboard.press("Enter");
    await search(x).waitFor({ timeout: 40_000 });
    assert.equal(await x.locator(".draft-bar").count(), 0);
    await x.close();
  });

  await step("one-time password: scanned from the page's QR code; typed keys are checked", async () => {
    // another website's code isn't offered for this login
    const elsewhere = await open(at("qr", "/qr"));
    const other = await popup(elsewhere);
    await choose(other, "Shop");
    await other.keyboard.press(`${MOD}+e`);
    await other.getByRole("button", { name: "add more" }).click();
    await other.getByRole("menuitem", { name: "One-Time Password" }).click();
    await field(other, "one-time password").waitFor();
    assert.equal(await other.getByRole("button", { name: "Scan the QR code on the page" }).count(), 0);
    await other.getByRole("button", { name: "Cancel" }).click();
    await other.getByRole("button", { name: "Discard" }).click();
    await other.locator("#editor").waitFor({ state: "detached" });
    await other.close();
    await elsewhere.close();
    const page = await open(at("shop", "/qr"));
    const tab = await tabId(page);
    await page.bringToFront();
    const opened = context.waitForEvent("page");
    await worker.evaluate((id) => chrome.windows.create({ url: chrome.runtime.getURL(`popup.html?tab=${id}`), type: "popup", width: 480, height: 640 }), tab);
    const p = await opened;
    await choose(p, "Shop").catch(async () => {
      await p.locator(".row", { hasText: "Shop" }).first().click();
    });
    await p.keyboard.press(`${MOD}+e`);
    await p.getByRole("button", { name: "add more" }).click();
    await p.getByRole("menuitem", { name: "One-Time Password" }).click();
    await field(p, "one-time password").fill("not a key!");
    await p.getByText("That isn't a valid one-time password setup key.").waitFor();
    await p.getByRole("button", { name: "Scan the QR code on the page" }).click();
    await until("the code's address", async () => (await field(p, "one-time password").inputValue()) === OTP);
    await save(p);
    assert.equal(allFields((await find("Shop"))!).find((f) => f.type === "otp")!.value, OTP);
    await p.close();
    await page.close();
  });

  await step("attachments, and moving to another vault with them", async () => {
    const p = await open(`chrome-extension://${ID}/popup.html?standalone=1`);
    await p.locator("#new-item").click();
    await p.locator('[data-category="DOCUMENT"]').click();
    await p.getByLabel("Title", { exact: true }).fill("Contract");
    const contents = Buffer.alloc(7 * 1024 * 1024, "0123456789abcdef"); // more than one part
    await p.locator("#editor input[type=file]").setInputFiles({ name: "contract.txt", mimeType: "text/plain", buffer: contents });
    await p.locator(".ed-file", { hasText: "contract.txt" }).waitFor({ timeout: 30_000 });
    await save(p);
    const before = (await find("Contract"))!;
    await p.locator("#edit-item").click();
    await p.getByLabel("Save in vault").last().selectOption({ label: "Work projects" });
    await p.getByText("leaves its history behind").waitFor();
    await p.getByLabel("Notes").fill("moved");
    await save(p);
    const all = (await stored()).filter((i) => i.title === "Contract");
    assert.equal(all.length, 1, "not in both vaults");
    assert.deepEqual([all[0].vaultId, all[0].notes, all[0].id === before.id], [work.record.id, "moved", false]);
    const ref = allFields(all[0])[0].file!;
    const bytes = await decryptFile(work.key, await api.downloadFile(ref.fileId), ref);
    assert.ok(Buffer.from(bytes).equals(contents));
    await p.close();
  });

  await step("the default vault takes new items, also logins saved from a page", async () => {
    await setting({ defaultVaultId: work.record.id });
    const page = await open(at("fresh", "/signup"));
    await page.fill("input[name=username]", "dave");
    await page.fill("input[name=password]", "daves-Password-123");
    const p = await popup(page);
    const r = (await say(p, { type: "saveLoginFromTab", tabId: await tabId(page) })) as { data: { itemId: string } };
    assert.equal((await stored()).find((i) => i.id === r.data.itemId)!.vaultId, work.record.id);
    await p.locator("#new-item").click();
    await p.locator('[data-category="SECURE_NOTE"]').click();
    assert.equal(await p.locator(".ed-vault select").inputValue(), work.record.id);
    await shot(p, "editor-note");
    await p.close();
    await page.close();
    await setting({ defaultVaultId: "" });
  });

  await step("archive with undo, and Recently Deleted", async () => {
    const p = await popup();
    await choose(p, "Archive me");
    const act = async (a: string) => {
      await p.locator(".detail-top").getByRole("button", { name: "More" }).click();
      if (a === "archive") await shot(p, "detail-menu");
      await p.locator(`[data-action="${a}"]`).click();
    };
    await act("archive");
    await p.getByRole("status").getByText("Archived").waitFor();
    assert.ok((await find("Archive me"))!.archivedAt);
    await p.getByRole("status").getByRole("button", { name: "Undo" }).click();
    await until("back", async () => !(await find("Archive me"))!.archivedAt);
    await choose(p, "Archive me");
    await act("trash");
    await until("in Recently Deleted", async () => (await find("Archive me"))!.trashedAt);
    await p.close();
  });

  await step("large type; revealed values can be dragged out, hidden ones can't", async () => {
    const p = await popup();
    await choose(p, "Leaky");
    const row = p.locator(".pane-detail .field", { hasText: "password" }).first();
    assert.equal(await row.locator("[draggable]").count(), 0, "dots aren't draggable");
    await row.getByRole("button", { name: "Show in large type" }).click();
    assert.equal(await p.locator(".large-chars").getAttribute("data-value"), LEAKED);
    await shot(p, "large-type");
    await p.keyboard.press("Escape");
    await p.locator(".large-chars").waitFor({ state: "detached" });
    await row.getByRole("button", { name: "Reveal" }).click();
    const dragged = await row.locator("[draggable]").evaluate((el) => {
      const dataTransfer = new DataTransfer();
      el.dispatchEvent(new DragEvent("dragstart", { bubbles: true, dataTransfer }));
      return dataTransfer.getData("text/plain");
    });
    assert.equal(dragged, LEAKED);
    await p.close();
  });

  await step("generator: history of what was copied or filled, cleared by its button and by locking", async () => {
    await say(await popup(), { type: "generatorHistory", op: "clear" });
    const p = await popup();
    await p.keyboard.press(`${MOD}+g`);
    const made: string[] = [];
    for (let i = 0; i < 22; i++) {
      await p.getByRole("button", { name: "Generate another" }).click();
      await p.getByRole("button", { name: "Copy", exact: true }).first().click();
      made.unshift(await p.locator(".gen-out .mono").innerText());
      await until("copied", async () => (await pasteboard(p)) === made[0]);
    }
    await p.locator("#gen-history").click();
    await until("the last 20", async () => (await p.locator("[data-generated]").count()) === 20);
    assert.deepEqual(await p.locator("[data-generated] .mono").allInnerTexts(), made.slice(0, 20));
    await shot(p, "generator-history");
    const disk = await worker.evaluate(async () => JSON.stringify(await chrome.storage.local.get(null)));
    assert.ok(!disk.includes(made[0]));
    await p.locator("#gen-history-clear").click();
    await until("empty", async () => (await p.locator("[data-generated]").count()) === 0);
    await p.close();
  });

  await step("a page's password rules: followed by the inline menu's suggestion, and what's used is remembered", async () => {
    const page = await open(at("rules", "/signup"));
    await page.focus("input[name=password]");
    const frame = await until("the menu", () => page.frames().find((f) => f.url().startsWith(`chrome-extension://${ID}/frame.html`)));
    await until("the suggestion", async () => /Use suggested password/.test(await frame.locator("body").innerText().catch(() => "")));
    await sleep(400);
    await page.keyboard.press("ArrowDown");
    await page.keyboard.press("Enter");
    const pw = await until("a password", () => page.inputValue("input[name=password]"));
    assert.ok(satisfiesRules(pw, parsePasswordRules(RULES)!), pw);
    const p = await popup(page);
    const h = (await say(p, { type: "generatorHistory", op: "list" })) as { data: { entries: { password: string; host: string }[] } };
    assert.deepEqual([h.data.entries[0].password, h.data.entries[0].host], [pw, "rules.localhost"]);
    // a page can't put anything of its own there: content scripts only name a password they were given
    await p.keyboard.press(`${MOD}+g`);
    await p.getByText("Fits rules.localhost's rules").waitFor();
    await shot(p, "generator-rules");
    const shown = await p.locator(".gen-out .mono").innerText();
    assert.ok(satisfiesRules(shown, parsePasswordRules(RULES)!), shown);
    await p.getByRole("tab", { name: "PIN" }).click();
    await p.getByText("Doesn't fit rules.localhost's rules").waitFor();
    await p.getByRole("tab", { name: "Random" }).click();
    await p.close();
    await page.close();
  });

  await step("breach checks: off until turned on, only a hash's first five characters are sent, answers are kept", async () => {
    const p = await popup();
    await choose(p, "Leaky");
    await sleep(600);
    assert.equal(lookups.length, 0, "opt-in");
    await say(p, { type: "saveSettings", settings: { breachChecks: true } });
    await p.reload();
    await choose(p, "Leaky");
    await p.locator('[data-alert="vulnerable"]').getByText("4711").waitFor();
    await p.locator('[data-alert="compromised"]').getByText("Leaky Inc").waitFor();
    await shot(p, "breaches");
    const prefix = createHash("sha1").update(LEAKED).digest("hex").toUpperCase().slice(0, 5);
    const mine = lookups.filter((u) => u.endsWith(`/${prefix}`));
    assert.equal(mine.length, 1);
    for (const u of lookups) assert.match(u, /^https:\/\/api\.pwnedpasswords\.com\/range\/[0-9A-F]{5}$/);
    await p.reload();
    await choose(p, "Leaky");
    await p.locator('[data-alert="vulnerable"]').waitFor();
    assert.equal(lookups.filter((u) => u.endsWith(`/${prefix}`)).length, 1, "from the cache");
    await p.close();
    await setting({ breachChecks: false });
  });

  await step("recently opened items under the empty search field, tags in the list menu, shortcuts help", async () => {
    const p = await popup();
    const row = (title: string) => p.locator(".pane-list .row", { hasText: title }).last();
    await row("Zebra").click();
    await sleep(200);
    await row("Leaky").click();
    await p.locator(".detail-head .title", { hasText: "Leaky" }).waitFor();
    await sleep(300);
    await p.close();
    const q = await popup();
    await until("recent items", async () => (await q.locator("[data-recents] .t1").allInnerTexts()).slice(0, 2).join() === "Leaky,Zebra");
    await shot(q, "recents");
    await search(q).fill("z");
    assert.equal(await q.locator("[data-recents]").count(), 0);
    await search(q).fill("");
    const ids = await worker.evaluate(async () => JSON.stringify(await chrome.storage.local.get(null)));
    assert.ok(!/Leaky|Zebra/.test(ids));
    await q.locator(".scope").click();
    await shot(q, "scope-menu");
    await q.locator('[data-scope="tag:Work"]').click();
    await until("only what has the tag", async () => (await q.locator(".pane-list .row .t1").allInnerTexts()).map((x) => x.split("\n")[0].replace("★", "")).sort().join() === "Shop,Signup");
    await q.getByRole("button", { name: "More" }).first().click();
    await q.getByRole("button", { name: "Keyboard shortcuts" }).click();
    await q.locator("#shortcuts").getByText("New item").waitFor();
    await shot(q, "shortcuts");
    await q.keyboard.press("Escape");
    await q.close();
  });

  await step("a template is only a starting point for new items", async () => {
    const page = await open(at("shop", "/login"));
    const p = await popup(page);
    await p.getByText("Zebra").first().waitFor();
    assert.equal(await p.locator(".row", { hasText: "Rack server" }).count(), 0, "not in the list");
    await p.locator("#new-item").click();
    await p.locator(`#templates [data-template="${template.id}"]`).click();
    await p.getByLabel("Title", { exact: true }).fill("Server 12");
    await save(p);
    const made = (await find("Server 12"))!;
    assert.deepEqual([made.category, made.vaultId, made.template, made.tags, allFields(made)[0].value], ["SERVER", work.record.id, undefined, ["Infrastructure"], "rack.example"]);
    assert.equal((await find("Rack server"))!.version, 1);
    await p.close();
    await page.close();
  });

  await step("offline: read-only, and it says so", async () => {
    const p = await popup();
    await choose(p, "Zebra");
    await context.route(`${BASE}/**`, (route) => route.abort());
    await p.keyboard.press(`${MOD}+e`);
    await field(p, "username").fill("offline edit");
    await p.locator("#save-item").click();
    await p.getByRole("alert").getByText("You're offline").waitFor();
    await p.close();
    const q = await popup();
    await q.locator(".draft-bar").getByText("Zebra").waitFor();
    await q.locator(".offline-bar", { hasText: "You're offline" }).waitFor();
    await q.locator("#new-item").click();
    await q.getByRole("status").getByText("Changes can't be saved").first().waitFor();
    assert.equal(await q.locator("#categories").count(), 0);
    await context.unroute(`${BASE}/**`);
    await say(q, { type: "sync" });
    await q.reload();
    await q.locator("#draft-continue").click();
    await save(q);
    assert.equal(allFields((await find("Zebra"))!)[0].value, "offline edit");
    await q.close();
  });

  await step("environment variables: a pasted .env file, and names that can't be used", async () => {
    const p = await popup();
    await p.locator("#new-item").click();
    await p.locator('[data-category="ENVIRONMENT"]').click();
    await p.getByLabel("Title", { exact: true }).fill("Staging");
    await p.getByRole("button", { name: "Add variable" }).click();
    await p.evaluate(() => navigator.clipboard.writeText("API_KEY=abc\nURL=https://x.example"));
    await p.getByLabel("Variable name").first().focus();
    await p.keyboard.press("ControlOrMeta+V");
    await until("two variables", async () => (await p.locator("[data-variable]").count()) === 2);
    await p.getByLabel("Variable name").first().fill("1BAD");
    await p.locator("#save-item").click();
    await p.getByRole("alert").getByText("Fix the variable names").waitFor();
    await shot(p, "editor-environment");
    await p.getByLabel("Variable name").first().fill("API_KEY");
    await save(p);
    assert.deepEqual(allFields((await find("Staging"))!).map((f) => [f.label, f.value, f.type]), [["API_KEY", "abc", "concealed"], ["URL", "https://x.example", "concealed"]]);
    await p.close();
  });

  await step("every category: its own fields, saved as the web app would", async () => {
    const p = await popup();
    for (const c of CATEGORIES.filter((c) => c.id !== "ENVIRONMENT")) {
      await p.locator("#new-item").click();
      await p.locator(`[data-category="${c.id}"]`).click();
      await p.getByLabel("Title", { exact: true }).fill(`Every ${c.id}`);
      if (c.id === "CREDIT_CARD") {
        await field(p, "number").fill("4242424242424242");
        assert.equal(await field(p, "number").inputValue(), "4242 4242 4242 4242");
        await field(p, "expiry date").fill("2031-05");
        await shot(p, "editor-card");
      }
      if (c.id === "IDENTITY") {
        await p.getByLabel("street").fill("1 Main St");
        await p.locator('[data-field="address"]').scrollIntoViewIfNeeded();
        await shot(p, "editor-identity");
      }
      if (c.id === "SSH_KEY") {
        await p.getByRole("button", { name: "Generate New Key" }).click();
        await p.getByText("SHA256:").waitFor();
        await shot(p, "editor-ssh");
      }
      if (c.id === "LOGIN") {
        await p.getByRole("button", { name: "add more" }).click();
        await p.getByRole("menuitem", { name: /^Sign-in Method/ }).click();
        await p.getByLabel("Provider", { exact: true }).selectOption("github");
        await p.getByLabel("GitHub account").fill("me@example.com");
        await shot(p, "editor-signin");
      }
      await save(p);
    }
    const all = new Map((await stored()).map((i) => [i.title, i]));
    for (const c of CATEGORIES.filter((c) => c.id !== "ENVIRONMENT")) {
      const i = all.get(`Every ${c.id}`)!;
      assert.equal(i.category, c.id);
      assert.deepEqual(i.sections.map((s) => s.title), ["", ...c.sections.map((s) => s.title)], c.id);
      assert.deepEqual(allFields(i).map((f) => f.label).filter((l) => l !== "sign in with"), [...c.fields, ...c.sections.flatMap((s) => s.fields)].map((f) => f.label), c.id);
    }
    const card = allFields(all.get("Every CREDIT_CARD")!);
    assert.deepEqual([card[1].value, card[2].value, card[4].value], ["Visa", "4242424242424242", "2031-05"]);
    assert.equal(allFields(all.get("Every IDENTITY")!).find((f) => f.type === "address")!.address!.street, "1 Main St");
    assert.match(allFields(all.get("Every SSH_KEY")!)[0].value, /BEGIN OPENSSH PRIVATE KEY/);
    assert.deepEqual(allFields(all.get("Every LOGIN")!).at(-1)!.signIn, { provider: "github", account: "me@example.com" });
    await p.close();
  });

  await step("signing out forgets the recently opened items", async () => {
    const p = await popup();
    await p.getByRole("button", { name: "More" }).first().click();
    await p.getByText("Settings", { exact: true }).click();
    await shot(p, "settings");
    await say(p, { type: "signOut" });
    const left = await worker.evaluate(async () => [await chrome.storage.local.get("prefs"), Object.keys(await chrome.storage.session.get(null))]);
    assert.deepEqual(left[0], {});
    assert.ok(!(left[1] as string[]).some((k) => /draft|generator|breaches/i.test(k)));
    await p.close();
  });

  assert.deepEqual(errors, [], "no errors in any page");
  console.log(`\n${passed} steps passed`);
} catch (e) {
  if (SHOTS) for (const [i, p] of context.pages().entries()) await p.screenshot({ path: path.join(SHOTS, `failed-${i}.png`) }).catch(() => {});
  throw e;
} finally {
  await context.close();
  server.close();
  server.closeAllConnections();
  fs.rmSync(profile, { recursive: true, force: true });
}
