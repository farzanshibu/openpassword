/**
 * Several accounts, saving while locked, "Ask before filling" and the browser's sign-in window: the Chrome build in a
 * real browser, against two real servers and local test sites.
 *
 *   npm run build -w @openpassword/extension
 *   node --experimental-strip-types --no-warnings apps/extension/tests/accounts.e2e.ts \
 *     --server http://127.0.0.1:3131 --data dir1 --server2 http://127.0.0.1:3132 --data2 dir2 [--shots dir]
 *
 * Each server needs a data folder of its own (the test reads sign-up codes from its outbox). The second one is reached
 * through a proxy here, which records what it's asked and can go away. OPENPASSWORD_EXTENSION_DIST: another build.
 */
import assert from "node:assert/strict";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { chromium, type BrowserContext, type CDPSession, type Page, type Worker } from "playwright";
import { ApiClient, KeyRing, applySync, createAccountMaterial, encryptItem, generateSecretKey, getPassword, getUsername, newItem, newVaultRecord, newWebsite, type Item } from "../../../packages/core/src/index.ts";
import { unattended } from "./unattended.ts";

const arg = (n: string) => (process.argv.includes(`--${n}`) ? process.argv[process.argv.indexOf(`--${n}`) + 1] : undefined);
const need = (n: string) => arg(n) ?? assert.fail(`--${n} is missing (see the top of this file)`);
const SHOTS = arg("shots");
const DIST = unattended(process.env.OPENPASSWORD_EXTENSION_DIST ?? path.join(path.dirname(fileURLToPath(import.meta.url)), "../dist"));
let passed = 0;
const step = async (name: string, fn: () => Promise<void>) => {
  await fn();
  passed++;
  console.log(`  ✓ ${name}`);
};
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
async function until<T>(what: string, fn: () => Promise<T> | T, ms = 15_000): Promise<NonNullable<T>> {
  const end = Date.now() + ms;
  for (;;) {
    const v = await fn();
    if (v) return v as NonNullable<T>;
    if (Date.now() > end) throw new Error(`timed out: ${what}`);
    await sleep(150);
  }
}

// ───────────── test sites, and the proxy to the second server ─────────────

const auths: { path: string; user: string; pass: string }[] = [];
const LOGIN = `<form method="post" action="/done"><label>Username <input name="username" autocomplete="username"></label><label>Password <input type="password" name="password" autocomplete="current-password"></label><button type="submit">Log in</button></form>`;
const CARD = `<form method="post" action="/done"><label>Card number <input name="cc" autocomplete="cc-number"></label><label>Expiry <input name="exp" autocomplete="cc-exp"></label><label>CVC <input name="cvc" autocomplete="cc-csc"></label></form>`;
const sites = http.createServer((req, res) => {
  req.resume().on("end", () => {
    const u = new URL(req.url ?? "/", "http://x");
    res.setHeader("content-type", "text/html; charset=utf-8");
    if (u.pathname.startsWith("/private")) {
      const [user, pass] = Buffer.from((req.headers.authorization ?? "").replace(/^Basic /, ""), "base64").toString().split(":");
      if (req.headers.authorization) auths.push({ path: u.pathname, user, pass });
      if (pass !== "basic-Secret-1") {
        res.writeHead(401, { "www-authenticate": 'Basic realm="Router"' });
        return res.end("<h1>Unauthorized</h1>");
      }
      return res.end(`<h1>Welcome ${user}</h1><img src="/private/pixel">`);
    }
    res.end(`<!doctype html><title>test</title>${u.pathname === "/login" ? LOGIN : u.pathname === "/pay" ? CARD : `<h1>${u.pathname}</h1>`}`);
  });
});
const target2 = new URL(need("server2"));
const seen2: string[] = [];
let down = false;
const proxy = http.createServer((req, res) => {
  seen2.push(req.url ?? "");
  if (down) return void res.writeHead(503).end();
  const up = http.request({ host: target2.hostname, port: target2.port, path: req.url, method: req.method, headers: req.headers }, (r) => {
    res.writeHead(r.statusCode ?? 502, r.headers);
    r.pipe(res);
  });
  up.on("error", () => res.writeHead(502).end());
  req.pipe(up);
});
const listen = (s: http.Server) => new Promise<number>((r) => s.listen(0, "127.0.0.1", () => r((s.address() as { port: number }).port)));
const PORT = await listen(sites);
const BASE1 = need("server");
const BASE2 = `http://127.0.0.1:${await listen(proxy)}`;
const at = (host: string, p: string) => `http://${host}.localhost:${PORT}${p}`;

// ───────────── two accounts ─────────────

interface Person {
  base: string;
  email: string;
  password: string;
  secretKey: string;
  /** what the server has now */
  items(): Promise<Item[]>;
}
async function person(name: string, base: string, data: string, logins: [title: string, user: string, pw: string, url: string][]): Promise<Person> {
  const email = `${name}-${Date.now().toString(36)}@example.com`;
  const password = `${name}'s long passphrase`;
  const secretKey = generateSecretKey();
  const api = new ApiClient({ baseUrl: base });
  const { verificationId } = await api.signupEmail(email);
  const box = path.join(data, "outbox");
  const mail = fs.readdirSync(box).filter((n) => n.includes(email.replace(/[^a-z0-9@.]/gi, "_"))).sort().at(-1)!;
  const { emailToken } = await api.signupEmailVerify(verificationId, fs.readFileSync(path.join(box, mail), "utf8").match(/^\d{6}$/m)![0]);
  const m = await createAccountMaterial(email, password, secretKey);
  const v = await newVaultRecord({ name: `${name}'s vault`, description: "", icon: "personal", color: "#4f7cff" }, "personal", m.keys.publicKey);
  const s = await api.signup({
    account: { name: `${name} account`, type: "individual" },
    user: { name, email },
    salt: m.salt,
    iterations: m.iterations,
    verifier: m.verifier,
    keyset: m.keyset,
    vault: { id: v.record.id, encAttrs: v.record.encAttrs, encVaultKey: v.record.encVaultKey },
    deviceName: "test",
    emailToken,
  });
  api.token = s.token;
  const put = async (i: Item) => api.putItem(i.id, { vaultId: i.vaultId, ...(await encryptItem(v.key, i)), baseVersion: 0 });
  for (const [title, user, pw, url] of logins) {
    const i = newItem("LOGIN", v.record.id);
    i.title = title;
    for (const f of i.sections[0].fields) f.value = f.purpose === "USERNAME" ? user : f.purpose === "PASSWORD" ? pw : f.value;
    i.websites = [newWebsite(url)];
    await put(i);
  }
  const card = newItem("CREDIT_CARD", v.record.id);
  card.title = `${name}'s Visa`;
  for (const f of card.sections.flatMap((x) => x.fields)) if (f.type === "creditCardNumber") f.value = "4111111111111111";
  await put(card);
  return { base, email, password, secretKey, items: async () => Object.values((await applySync(new KeyRing(m.keys), await api.sync(), {}, true)).items) };
}
const alice = await person("alice", BASE1, need("data"), [
  ["Shop (alice)", "alice@shop", "alices-shop-Password-1", at("shop", "/login")],
  ["Router", "admin", "basic-Secret-1", at("router", "/private")],
  ["Old router", "admin", "not-the-password", at("oldrouter", "/private")],
  ["Alice only", "a", "alices-Example-Password", "https://alice-only.example.com"],
]);
const bob = await person("bob", BASE2, need("data2"), [
  ["Shop (bob)", "bob@shop", "bobs-shop-Password-1", at("shop", "/login")],
  ["Bob only", "b", "bobs-Example-Password", "https://bob-only.example.org"],
]);

// ───────────── the browser ─────────────

const profile = fs.mkdtempSync(path.join(os.tmpdir(), "opw-accounts-"));
let context: BrowserContext;
let worker: Worker;
let ID: string;
async function launch() {
  context = await chromium.launchPersistentContext(profile, {
    channel: "chromium",
    headless: true,
    viewport: { width: 1100, height: 760 },
    chromiumSandbox: true,
    args: [`--disable-extensions-except=${DIST}`, `--load-extension=${DIST}`],
  });
  worker = context.serviceWorkers()[0] ?? (await context.waitForEvent("serviceworker"));
  ID = new URL(worker.url()).host;
}
await launch();

interface Node {
  nodeName: string;
  nodeValue: string;
  children?: Node[];
  shadowRoots?: Node[];
}
const open = async (url: string) => {
  const p = await context.newPage();
  await p.goto(url);
  return p;
};
const ours = (page: Page) => page.frames().filter((f) => f.url().startsWith(`chrome-extension://${ID}/frame.html`));
const frameText = async (page: Page) => (await Promise.all(ours(page).map((f) => f.locator("body").innerText().catch(() => "")))).join("\n");
async function clickInFrame(page: Page, label: string) {
  const f = await until(`"${label}" in our frame`, async () => {
    for (const x of ours(page)) if (await x.getByRole("button", { name: label, exact: true }).count().catch(() => 0)) return x;
    return null;
  });
  await sleep(500); // the frame ignores clicks until it was visible for a moment
  await f.getByRole("button", { name: label, exact: true }).click();
}
const popup = () => open(`chrome-extension://${ID}/popup.html?standalone=1`);
/** a request as the popup sends it */
let ctl: Page | null = null;
async function ask<T = Record<string, unknown>>(type: string, m: object = {}): Promise<T> {
  if (!ctl || ctl.isClosed()) ctl = await open(`chrome-extension://${ID}/icons/icon-16.png`).catch(async () => popup());
  const r = (await ctl.evaluate((x) => chrome.runtime.sendMessage(x), { type, ...m })) as { ok: boolean; data: T; error?: string };
  if (!r.ok) throw new Error(r.error);
  return r.data;
}
interface Account {
  id: string;
  phase: string;
  email: string;
  offline: boolean;
  isDefault: boolean;
}
const list = async () => (await ask<{ accounts: Account[] }>("state")).accounts;
const the = async (p: Person) => (await list()).find((a) => a.email === p.email)!;
const storage = (area: "local" | "session") => ctl!.evaluate((a) => chrome.storage[a].get(null), area) as Promise<Record<string, unknown>>;
const shot = async (p: Page, n: string) => {
  if (SHOTS) await p.waitForTimeout(500).then(() => p.screenshot({ path: path.join(SHOTS, `${n}.png`) }));
};
const signInWith = async (p: Page, who: Person) => {
  await p.fill("#server", who.base);
  await p.fill("#email", who.email);
  await p.fill("#sk", who.secretKey);
  await p.fill("#pw", who.password);
  await p.click("#signin");
};
/** the window that asks before filling / for the browser's sign-in */
const confirmWindow = () => until("the confirmation window", () => context.pages().find((p) => p.url().includes("frame.html?confirm=")));
const noConfirmWindow = async (ms = 1500) => {
  await sleep(ms);
  assert.equal(context.pages().filter((p) => p.url().includes("frame.html?confirm=")).length, 0, "no window");
};
async function stopWorker() {
  const cdp: CDPSession = await context.newCDPSession(ctl!);
  await cdp.send("ServiceWorker.enable");
  await cdp.send("ServiceWorker.stopAllWorkers");
  await cdp.detach();
  await sleep(500);
}

try {
  await step("an install from before several accounts keeps its account: locked, not signed out", async () => {
    const p = await popup();
    await signInWith(p, alice);
    await p.waitForEvent("close", { timeout: 60_000 }).catch(() => {});
    const { id } = await the(alice);
    // what 0.5 had on disk
    await ctl!.evaluate(async (acct) => {
      const all = await chrome.storage.local.get(null);
      const old = Object.fromEntries(["config", "offline", "offlineSyncedAt", "prefs"].map((k) => [k, all[`acct:${acct}:${k}`]]).filter(([, v]) => v !== undefined));
      await chrome.storage.local.clear();
      await chrome.storage.local.set({ ...old, settings: { autoLockMinutes: 10, signInBar: false } });
    }, id);
    await context.close();
    ctl = null;
    await launch();
    const [a] = await list();
    assert.equal(a.phase, "locked");
    assert.equal(a.email, alice.email);
    const disk = await storage("local");
    assert.ok(!("config" in disk) && !("offline" in disk), "the old names are gone");
    assert.ok(disk[`acct:${a.id}:offline`], "the offline copy came along");
    const q = await popup();
    await q.fill("#pw", alice.password);
    await q.keyboard.press("Enter");
    await until("unlocked", async () => (await the(alice)).phase === "unlocked");
    if (!q.isClosed()) await q.close();
  });

  await step("a second account on another server, added from the popup", async () => {
    const p = await popup();
    await p.getByRole("button", { name: "More" }).first().click();
    await p.click("#add-account");
    await shot(p, "add-account");
    await signInWith(p, bob);
    await until("both unlocked", async () => (await list()).filter((a) => a.phase === "unlocked").length === 2, 60_000);
    if (!p.isClosed()) await p.close();
    const { items, vaults } = await ask<{ items: Item[]; vaults: { id: string; accountId: string; serverUrl: string }[] }>("items");
    assert.ok(items.some((i) => i.title === "Shop (alice)") && items.some((i) => i.title === "Shop (bob)"));
    assert.equal(new Set(vaults.map((v) => v.accountId)).size, 2);
    const q = await popup();
    await q.setViewportSize({ width: 760, height: 560 });
    await q.getByRole("button", { name: "More" }).first().click();
    await shot(q, "accounts-menu");
    await q.locator(`[data-account="${(await the(bob)).id}"]`).click();
    await until("only bob's items", async () => !/alice/i.test(await q.locator(".pane-list").innerText()));
    await q.close();
  });

  await step("logins of both accounts are offered, and each fills its own", async () => {
    const p = await open(at("shop", "/login"));
    await p.focus("input[name=username]");
    await until("both logins", async () => /alice@shop/.test(await frameText(p)) && /bob@shop/.test(await frameText(p)));
    await shot(p, "both-accounts");
    await p.keyboard.type("bob");
    await until("only bob's", async () => !/alice@shop/.test(await frameText(p)));
    await p.keyboard.press("ArrowDown");
    await p.keyboard.press("Enter");
    await until("filled", async () => (await p.inputValue("input[name=password]")) === "bobs-shop-Password-1");
    await p.close();
  });

  await step("a server is only asked for logos of its own account's sites", async () => {
    // (the popup already asked for the ones it showed: they're cached)
    await ask("icons", { domains: ["alice-only.example.com", "bob-only.example.org"] });
    const asked = seen2.filter((u) => u.startsWith("/api/icons"));
    assert.ok(asked.some((u) => u.includes("bob-only")), asked.join());
    assert.ok(!asked.some((u) => u.includes("alice-only")), "bob's server never hears about alice's site");
  });

  await step("pages of both servers count as OpenPassword's own", async () => {
    for (const base of [BASE1, BASE2]) {
      const p = await open(`${base}/api/health`);
      const tab = await ctl!.evaluate(async (u) => (await chrome.tabs.query({})).find((t) => t.url === u)!.id!, p.url());
      await assert.rejects(ask("saveLoginFromTab", { tabId: tab }), /only save logins for websites/);
      await p.close();
    }
  });

  await step("new logins go to the chosen account, a changed password to the login's own", async () => {
    const b = await the(bob);
    await ask("saveSettings", { settings: { defaultAccount: b.id } });
    const p = await open(at("fresh", "/login"));
    await p.fill("input[name=username]", "newcomer");
    await p.fill("input[name=password]", "a-New-Password-1");
    await p.click("button[type=submit]");
    await until("the prompt names the account", async () => /Save login/.test(await frameText(p)) && /bob account/.test(await frameText(p)));
    await shot(p, "save-in-account");
    await clickInFrame(p, "Save");
    await until("on bob's server", async () => (await bob.items()).some((i) => getUsername(i) === "newcomer"));
    assert.ok(!(await alice.items()).some((i) => getUsername(i) === "newcomer"));
    await p.goto(at("shop", "/login"));
    await p.fill("input[name=username]", "alice@shop");
    await p.fill("input[name=password]", "alices-changed-Password-2");
    await p.click("button[type=submit]");
    await until("the update prompt", async () => /Update password/.test(await frameText(p)) && /alice account/.test(await frameText(p)));
    await clickInFrame(p, "Update");
    await until("on alice's server", async () => (await alice.items()).some((i) => getPassword(i) === "alices-changed-Password-2"));
    assert.ok(!(await bob.items()).some((i) => getPassword(i) === "alices-changed-Password-2"));
    await p.close();
  });

  await step("a stopped background brings both accounts back, each with its own server", async () => {
    await stopWorker();
    assert.deepEqual((await list()).map((a) => a.phase), ["unlocked", "unlocked"]);
    const { items } = await ask<{ items: Item[] }>("items");
    assert.ok(items.some((i) => i.title === "Shop (alice)") && items.some((i) => i.title === "Shop (bob)"));
  });

  await step("one server going away makes only its own account read-only", async () => {
    down = true;
    await ask("sync");
    assert.equal((await the(bob)).offline, true);
    assert.equal((await the(alice)).offline, false);
    await stopWorker();
    const started = Date.now();
    const { items } = await ask<{ items: Item[] }>("items");
    assert.ok(items.some((i) => i.title === "Shop (bob)"), "from the copy kept here");
    assert.ok(Date.now() - started < 9000, "without waiting for the server that's away");
    const p = await open(at("offline", "/login"));
    await ask("saveSettings", { settings: { defaultAccount: (await the(alice)).id } });
    await p.fill("input[name=username]", "while-bob-is-away");
    await p.fill("input[name=password]", "another-New-Password-1");
    await p.click("button[type=submit]");
    await clickInFrame(p, "Save");
    await until("saved to alice", async () => (await alice.items()).some((i) => getUsername(i) === "while-bob-is-away"));
    await p.close();
    down = false;
    await ask("sync");
    assert.equal((await the(bob)).offline, false);
  });

  await step("locking one account leaves the other", async () => {
    const a = await the(alice);
    await ask("lock", { accountId: a.id });
    assert.deepEqual([(await the(alice)).phase, (await the(bob)).phase], ["locked", "unlocked"]);
    const session = JSON.stringify(await storage("session"));
    assert.ok(!session.includes("alices-") && !Object.keys(await storage("session")).includes(`acct:${a.id}:cache`), "nothing decrypted of alice's is left");
    const p = await open(at("shop", "/login"));
    await p.focus("input[name=username]");
    await until("bob's login", async () => /bob@shop/.test(await frameText(p)));
    assert.ok(!/alice@shop/.test(await frameText(p)));
    await p.close();
    const q = await popup();
    await q.getByRole("button", { name: "More" }).first().click();
    await q.locator(`[data-account="${a.id}"]`).click();
    await q.fill("#pw", alice.password);
    await q.keyboard.press("Enter");
    await until("both again", async () => (await list()).every((x) => x.phase === "unlocked"));
    if (!q.isClosed()) await q.close();
  });

  await step("a login submitted while locked: nothing on disk, saved after unlocking", async () => {
    await ask("saveSettings", { settings: { defaultAccount: (await the(alice)).id } });
    await ask("lock");
    assert.ok((await list()).every((a) => a.phase === "locked"));
    const SECRET = "typed-while-locked-Password-9";
    const p = await open(at("later", "/login"));
    await p.fill("input[name=username]", "late");
    await p.fill("input[name=password]", SECRET);
    await p.click("button[type=submit]");
    await until("the prompt on the next page", async () => /Unlock it to save this login/.test(await frameText(p)));
    await shot(p, "locked-save");
    assert.ok(!(await frameText(p)).includes(SECRET), "the prompt doesn't show the password");
    assert.ok(!(await p.content()).includes(SECRET), "nor does the page have it");
    assert.ok(!JSON.stringify(await storage("local")).includes(SECRET), "not in storage.local");
    assert.ok(JSON.stringify(await storage("session")).includes(SECRET), "in memory only");
    const onDisk = fs.readdirSync(profile, { recursive: true, withFileTypes: true }).filter((e) => e.isFile() && /Extension|Storage|IndexedDB/i.test(e.parentPath));
    for (const e of onDisk) assert.ok(!fs.readFileSync(path.join(e.parentPath, e.name)).includes(SECRET), `not in ${e.name}`);
    await stopWorker();
    await clickInFrame(p, "Unlock OpenPassword");
    await ask("unlock", { accountId: (await the(alice)).id, password: alice.password });
    await until("the real prompt", async () => /Never for this site/.test(await frameText(p)));
    await clickInFrame(p, "Save");
    await until("saved", async () => (await alice.items()).some((i) => getPassword(i) === SECRET));
    await until("forgotten", async () => !JSON.stringify(await storage("session")).includes(SECRET));
    await p.close();
  });

  await step("typed while locked but already saved: the prompt just goes", async () => {
    await ask("lock");
    const p = await open(at("later", "/login"));
    await p.fill("input[name=username]", "late");
    await p.fill("input[name=password]", "typed-while-locked-Password-9");
    await p.click("button[type=submit]");
    await until("the prompt", async () => /Unlock it to save this login/.test(await frameText(p)));
    await ask("unlock", { accountId: (await the(alice)).id, password: alice.password });
    await until("gone", async () => ours(p).length === 0);
    assert.ok(!JSON.stringify(await storage("session")).includes("typed-while-locked-Password-9"));
    await p.close();
  });

  await step("ask before filling logins: nothing is filled until the window says so", async () => {
    await ask("saveSettings", { settings: { askLogins: true } });
    const p = await open(at("shop", "/login"));
    const choose = async () => {
      await p.fill("input[name=username]", "");
      await p.locator("input[name=password]").focus();
      await p.locator("input[name=username]").focus();
      await until("the menu", async () => /alice@shop/.test(await frameText(p)));
      await p.keyboard.type("alice");
      await sleep(400);
      await p.keyboard.press("ArrowDown");
      await p.keyboard.press("Enter");
    };
    await choose();
    const w = await confirmWindow();
    await w.getByText("Fill login on shop.localhost?").waitFor();
    assert.match(await w.locator("body").innerText(), /alice@shop[\s\S]*http:\/\/shop\.localhost/);
    await shot(w, "ask-login");
    assert.equal(await p.inputValue("input[name=password]"), "");
    await w.getByRole("button", { name: "Cancel" }).click();
    await sleep(800);
    assert.equal(await p.inputValue("input[name=password]"), "", "cancelled: still empty");
    await choose();
    const w2 = await confirmWindow();
    await sleep(700);
    await w2.getByRole("button", { name: "Fill" }).click();
    await until("filled", async () => (await p.inputValue("input[name=password]")) === "alices-changed-Password-2");
    await ask("saveSettings", { settings: { askLogins: false } });
    await p.close();
  });

  await step("ask before filling cards, also when locking meanwhile", async () => {
    await ask("saveSettings", { settings: { askCards: true } });
    const p = await open(at("shop", "/pay"));
    const choose = async () => {
      await p.locator("input[name=cvc]").focus();
      await p.locator("input[name=cc]").focus();
      await until("the menu", async () => /Visa/.test(await frameText(p)));
      await sleep(400);
      await p.keyboard.press("ArrowDown");
      await p.keyboard.press("Enter");
    };
    await choose();
    let w = await confirmWindow();
    await w.getByText("Fill card on shop.localhost?").waitFor();
    assert.equal(await p.inputValue("input[name=cc]"), "");
    await sleep(700);
    await w.getByRole("button", { name: "Fill" }).click();
    await until("filled", async () => (await p.inputValue("input[name=cc]")).replace(/\s/g, "") === "4111111111111111");
    await p.reload();
    await choose();
    w = await confirmWindow();
    await ask("lock");
    await until("the window closes with the lock", () => w.isClosed());
    assert.equal(await p.inputValue("input[name=cc]"), "");
    await ask("unlock", { accountId: (await the(alice)).id, password: alice.password });
    await ask("saveSettings", { settings: { askCards: false } });
    await p.close();
  });

  await step("the browser's sign-in window: asks, then sends the chosen login to that site only", async () => {
    auths.length = 0;
    const p = await context.newPage();
    const nav = p.goto(at("router", "/private"));
    const w = await confirmWindow();
    await w.getByText("Sign in to router.localhost?").waitFor();
    await shot(w, "basic-auth");
    assert.equal(auths.length, 0, "nothing was sent by itself");
    await sleep(700);
    await w.getByRole("button", { name: "Sign in" }).click();
    await nav;
    assert.match(await p.locator("body").innerText(), /Welcome admin/);
    assert.ok(auths.every((a) => a.user === "admin" && a.pass === "basic-Secret-1"));
    await p.close();
  });

  await step("… Cancel leaves it to the browser; a refused login isn't tried again; no login, no question", async () => {
    const p = await context.newPage();
    auths.length = 0;
    let nav = p.goto(at("oldrouter", "/private")).catch(() => null);
    let w = await confirmWindow();
    await w.getByRole("button", { name: "Cancel" }).click();
    await nav;
    assert.equal(auths.length, 0);
    nav = p.goto(at("oldrouter", "/private")).catch(() => null);
    w = await confirmWindow();
    await sleep(700);
    await w.getByRole("button", { name: "Sign in" }).click();
    await nav;
    assert.equal(auths.length, 1, "sent once");
    await noConfirmWindow();
    await p.goto(at("unknown", "/private")).catch(() => null);
    await noConfirmWindow();
    await ask("lock");
    await p.goto(at("router2", "/private")).catch(() => null);
    await noConfirmWindow();
    await ask("unlock", { accountId: (await the(alice)).id, password: alice.password });
    await ask("saveSettings", { settings: { basicAuth: false } });
    await p.goto(at("oldrouter", "/private/other")).catch(() => null);
    await noConfirmWindow();
    await p.close();
  });

  await step("signing out of one account deletes what's kept for it, and nothing of the other's", async () => {
    const [a, b] = [await the(alice), await the(bob)];
    await ask("signOut", { accountId: a.id });
    assert.deepEqual((await list()).map((x) => x.id), [b.id]);
    const keys = [...Object.keys(await storage("local")), ...Object.keys(await storage("session"))];
    assert.ok(!keys.some((k) => k.startsWith(`acct:${a.id}:`)), keys.join());
    assert.ok(keys.includes(`acct:${b.id}:config`) && keys.includes(`acct:${b.id}:offline`));
    await ask("unlock", { accountId: b.id, password: bob.password });
    assert.equal((await the(bob)).phase, "unlocked");
  });

  console.log(`\n${passed} steps passed`);
} finally {
  await context!.close().catch(() => {});
  for (const s of [sites, proxy]) {
    s.close();
    s.closeAllConnections();
  }
  fs.rmSync(profile, { recursive: true, force: true });
}
