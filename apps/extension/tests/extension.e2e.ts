/**
 * The Chrome build in a real browser, against a real server and local test sites: signing in, the inline menu, the
 * sign-in bar, what it leaves alone, paste warnings, "Sign in automatically", "Open and fill" and the popup.
 *
 *   npm run build -w @openpassword/extension
 *   node --experimental-strip-types --no-warnings apps/extension/tests/extension.e2e.ts --server http://127.0.0.1:3000 --data path/to/.data [--shots dir]
 *
 * Uses Playwright's Chromium with a throwaway profile (branded Chrome doesn't load unpacked extensions any more).
 */
import assert from "node:assert/strict";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { chromium, type CDPSession, type Page } from "playwright";
import { ApiClient, createAccountMaterial, encryptItem, generateSecretKey, newItem, newVaultRecord, newWebsite, parseOtp, totp, type Item } from "../../../packages/core/src/index.ts";
import { unattended } from "./unattended.ts";

const arg = (n: string) => (process.argv.includes(`--${n}`) ? process.argv[process.argv.indexOf(`--${n}`) + 1] : undefined);
const BASE = arg("server") ?? "http://127.0.0.1:3000";
const DATA = arg("data") ?? path.join(process.cwd(), ".data");
const SHOTS = arg("shots");
/** (OPENPASSWORD_EXTENSION_DIST: a build of your own, see build.mjs --out) */
const DIST = unattended(process.env.OPENPASSWORD_EXTENSION_DIST ?? path.join(path.dirname(fileURLToPath(import.meta.url)), "../dist"));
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

const posts: { host: string; url: string; body: string }[] = [];
const PAGES: Record<string, string> = {
  "/login": `<form id="login" method="post" action="/done"><button type="submit" name="how" value="google">Sign in with Google</button>
    <label>Username <input name="username" autocomplete="username"></label><label>Password <input type="password" name="password" autocomplete="current-password"></label>
    <button type="submit" id="go" name="how" value="password" disabled>Log in</button></form>
    <script>document.forms[0].addEventListener("input", () => setTimeout(() => { go.disabled = !document.forms[0].password.value; }, 400));</script>`,
  "/otp": `<form method="post" action="/done"><label>Promo code <input name="promo_code"></label><label>Steam Guard code <input name="auth_code" autocomplete="one-time-code"></label></form>`,
  "/news": `<h1>Blog</h1><form id="newsletter-form" method="post" action="/done"><input type="email" name="email" placeholder="Your email"><button>Subscribe</button></form>`,
  "/ignored": `<div data-1p-ignore><form method="post" action="/done"><input name="username" autocomplete="username"><input type="password" name="password"><button>Log in</button></form></div>`,
  "/done": `<h1>Done</h1>`,
  "/signup": `<form method="post" action="/done"><input name="username" autocomplete="username"><input type="password" name="a" autocomplete="new-password"><input type="password" name="b" autocomplete="new-password"><button>Sign up</button></form>`,
  "/address": `<form method="post" action="/done"><label>Your email <input type="email" name="email"></label><button>Save</button></form>`,
  // a code field that submits by itself when it's full
  "/code": `<form id="f" method="post" action="/done"><label>Steam Guard code <input name="auth_code" autocomplete="one-time-code" maxlength="5"></label><button>Verify</button></form>
    <script>f.auth_code.addEventListener("input", (e) => { if (e.target.value.length === 5) setTimeout(() => f.requestSubmit(), 50); });</script>`,
  // a single-page app: signing in only takes the form away
  "/spa": `<div id="app"><form><input name="username" autocomplete="username"><input type="password" name="password"><button>Log in</button></form></div>`,
  // a page that never stops changing
  "/busy": `<form><input name="username" autocomplete="username"><input type="password" name="password"><button>Log in</button></form><div id="feed"></div>
    <script>setInterval(() => { for (let i = 0; i < 40; i++) { const d = document.createElement("div"); d.innerHTML = "<span>row</span><input name=cell>"; feed.append(d); } while (feed.children.length > 3000) feed.firstChild.remove(); }, 10);</script>`,
};
const server = http.createServer((req, res) => {
  let body = "";
  req.on("data", (d) => (body += d));
  req.on("end", () => {
    const u = new URL(req.url ?? "/", "http://x");
    if (req.method === "POST") posts.push({ host: req.headers.host ?? "", url: req.url ?? "", body });
    res.setHeader("content-type", "text/html; charset=utf-8");
    res.end(`<!doctype html><title>test</title>${PAGES[u.pathname] ?? "<h1>Home</h1>"}`);
  });
});
const second = http.createServer((req, res) => server.emit("request", req, res));
const listen = (s: http.Server) => new Promise<number>((r) => s.listen(0, "127.0.0.1", () => r((s.address() as { port: number }).port)));
const PORT = await listen(server);
const PORT2 = await listen(second);
const at = (host: string, p: string, port = PORT) => `http://${host}.localhost:${port}${p}`;

// ───────────── an account with some logins ─────────────

const email = `ext-${Date.now().toString(36)}@example.com`;
const password = "a long extension passphrase";
const secretKey = generateSecretKey();
const SHOP_PW = "correct-Horse-battery-7";
const STEAM = "steam://GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
{
  const api = new ApiClient({ baseUrl: BASE });
  const { verificationId } = await api.signupEmail(email);
  const box = path.join(DATA, "outbox");
  const mail = fs.readdirSync(box).filter((n) => n.includes(email.replace(/[^a-z0-9@.]/gi, "_"))).sort().at(-1)!;
  const emailToken = (await api.signupEmailVerify(verificationId, fs.readFileSync(path.join(box, mail), "utf8").match(/^\d{6}$/m)![0])).emailToken;
  const m = await createAccountMaterial(email, password, secretKey);
  const v = await newVaultRecord({ name: "Personal", description: "", icon: "personal", color: "#4f7cff" }, "personal", m.keys.publicKey);
  const s = await api.signup({
    account: { name: "Ext", type: "individual" },
    user: { name: "Ext Tester", email },
    salt: m.salt,
    iterations: m.iterations,
    verifier: m.verifier,
    keyset: m.keyset,
    vault: { id: v.record.id, encAttrs: v.record.encAttrs, encVaultKey: v.record.encVaultKey },
    deviceName: "test",
    emailToken,
  });
  api.token = s.token;
  const login = async (title: string, user: string, pw: string, url: string, more?: (i: Item) => void) => {
    const i = newItem("LOGIN", v.record.id);
    i.title = title;
    for (const f of i.sections[0].fields) f.value = f.purpose === "USERNAME" ? user : f.purpose === "PASSWORD" ? pw : f.value;
    i.websites = [newWebsite(url)];
    more?.(i);
    await api.putItem(i.id, { vaultId: i.vaultId, ...(await encryptItem(v.key, i)), baseVersion: 0 });
  };
  await login("Shop alice", "alice", SHOP_PW, at("shop", "/login"), (i) => (i.favorite = true));
  await login("Shop bob", "bob", "hunter2", at("shop", "/login"));
  await login("Reuser", "carol", "hunter2", at("other", "/login"));
  await login("NAS", "admin", "nas-Password-99-long", at("nas", "/login"), (i) => (i.websites[0].autofill = "exact"));
  await login("Steam", "gabe", "steam-Password-42-long", at("steam", "/otp"), (i) => i.sections[0].fields.push({ id: "otp1", type: "otp", label: "one-time password", value: STEAM }));
}

// ───────────── the browser ─────────────

const profile = fs.mkdtempSync(path.join(os.tmpdir(), "opw-ext-"));
const context = await chromium.launchPersistentContext(profile, {
  channel: "chromium",
  headless: true,
  viewport: { width: 1100, height: 760 },
  chromiumSandbox: true,
  permissions: ["clipboard-read", "clipboard-write"],
  args: [`--disable-extensions-except=${DIST}`, `--load-extension=${DIST}`],
});
const worker = context.serviceWorkers()[0] ?? (await context.waitForEvent("serviceworker"));
const ID = new URL(worker.url()).host;

/** text of OpenPassword's own UI in a page (a closed shadow root, which only the debugger can read) */
interface Node {
  nodeName: string;
  nodeValue: string;
  backendNodeId: number;
  children?: Node[];
  shadowRoots?: Node[];
}
const sessions = new Map<Page, CDPSession>();
async function ui(page: Page): Promise<{ text: string; find: (label: string) => Node | null }> {
  const cdp = sessions.get(page) ?? (await context.newCDPSession(page));
  sessions.set(page, cdp);
  const { root } = (await cdp.send("DOM.getDocument", { depth: -1, pierce: true })) as unknown as { root: Node };
  const kids = (n: Node) => [...(n.shadowRoots ?? []), ...(n.children ?? [])];
  const host = (n: Node): Node | null => (n.nodeName === "OPW-UI" ? n : (kids(n).map(host).find(Boolean) ?? null));
  const text = (n: Node): string => (n.nodeName === "STYLE" ? "" : n.nodeName === "#text" ? n.nodeValue : kids(n).map(text).join(" "));
  const h = host(root);
  const find = (label: string, n: Node | null = h): Node | null => (!n ? null : n.nodeName === "BUTTON" && text(n).trim() === label ? n : (kids(n).map((k) => find(label, k)).find(Boolean) ?? null));
  return { text: h ? text(h).trim() : "", find };
}
async function clickUi(page: Page, label: string) {
  const n = await until(`"${label}" in the page`, async () => (await ui(page)).find(label));
  const { model } = (await sessions.get(page)!.send("DOM.getBoxModel", { backendNodeId: n.backendNodeId })) as { model: { content: number[] } };
  const q = model.content;
  await page.mouse.click((q[0] + q[4]) / 2, (q[1] + q[5]) / 2);
}
const ours = (page: Page) => page.frames().filter((f) => f.url().startsWith(`chrome-extension://${ID}/frame.html`));
const menuText = async (page: Page) => (await Promise.all(ours(page).map((f) => f.locator("body").innerText().catch(() => "")))).join("\n");
/** a button of a dialog, in the extension's own frame */
async function clickDialog(page: Page, label: string) {
  const f = await until(`"${label}" in a dialog`, async () => {
    for (const x of ours(page)) if (await x.getByRole("button", { name: label, exact: true }).count().catch(() => 0)) return x;
  });
  await sleep(700); // (a dialog that has only just appeared doesn't take clicks)
  await f.getByRole("button", { name: label, exact: true }).click();
}
const open = async (url: string) => {
  const p = await context.newPage();
  await p.goto(url);
  return p;
};
const popup = async (page?: Page) => {
  const url = page?.url();
  const tab = url ? await worker.evaluate(async (u) => (await chrome.tabs.query({})).find((t) => t.url === u)?.id, url) : 0;
  return open(`chrome-extension://${ID}/popup.html?standalone=1${tab ? `&tab=${tab}` : ""}`);
};
const setting = async (s: object) => {
  const p = await popup();
  await p.evaluate((settings) => chrome.runtime.sendMessage({ type: "saveSettings", settings }), s);
  await p.close();
};
const shot = async (p: Page, n: string) => {
  if (!SHOTS) return;
  await sleep(700); // let animations finish
  await p.screenshot({ path: path.join(SHOTS, `${n}.png`) });
};
const copyText = (p: Page, text: string) => p.evaluate((x) => navigator.clipboard.writeText(x), text);

try {
  await step("sign in from the popup", async () => {
    const p = await popup();
    await p.fill("#server", BASE);
    await p.fill("#email", email);
    await p.fill("#sk", secretKey);
    await p.fill("#pw", password);
    await p.click("#signin");
    await p.waitForEvent("close", { timeout: 60_000 }).catch(() => {});
    const q = await popup();
    await q.getByText("Shop alice").first().waitFor();
    await q.close();
  });

  await step("the sign-in bar shows on a login page, not over a newsletter form", async () => {
    const p = await open(at("shop", "/login"));
    await until("the bar", async () => /Sign in/.test((await ui(p)).text) && /Shop/.test((await ui(p)).text));
    await shot(p, "bar");
    await p.goto(at("shop", "/news"));
    await p.focus("input[name=email]");
    await sleep(4000);
    const { text, find } = await ui(p);
    assert.ok(!/Shop/.test(text) && !find("Sign in"), text);
    assert.equal(ours(p).length, 0, "no menu");
    await p.close();
    await setting({ signInBar: false });
  });

  await step("typing narrows the inline menu; the choice fills the login it names", async () => {
    const p = await open(at("shop", "/login"));
    await p.focus("input[name=username]");
    await until("both logins", async () => /alice[\s\S]*bob|bob[\s\S]*alice/.test(await menuText(p)));
    await p.keyboard.type("bo");
    await until("only bob", async () => /bob/.test(await menuText(p)) && !/alice/.test(await menuText(p)));
    await shot(p, "menu-filtered");
    await p.keyboard.press("ArrowDown");
    await p.keyboard.press("Enter");
    await until("bob filled", async () => (await p.inputValue("input[name=username]")) === "bob" && (await p.inputValue("input[name=password]")) === "hunter2");
    assert.equal(posts.length, 0, "nothing was submitted");
    await p.close();
  });

  await step("fields marked data-1p-ignore are left alone", async () => {
    const p = await open(at("shop", "/ignored"));
    await p.focus("input[name=username]");
    await sleep(1200);
    assert.equal(ours(p).length, 0);
    await p.close();
  });

  await step("a login for one port isn't offered on another", async () => {
    for (const [port, want] of [[PORT, true], [PORT2, false]] as const) {
      const p = await open(at("nas", "/login", port));
      await p.focus("input[name=username]");
      if (want) await until("the NAS login", async () => /admin/.test(await menuText(p)));
      else {
        await sleep(1500);
        assert.equal(ours(p).length, 0);
      }
      await p.close();
    }
  });

  await step("a new login on a port of its own is saved for that port only", async () => {
    const p = await open(at("fresh", "/login"));
    await p.fill("input[name=username]", "dave");
    await p.fill("input[name=password]", "daves-Password-123");
    const q = await popup(p);
    const saved = await q.evaluate(async (tabUrl) => {
      const tab = (await chrome.tabs.query({})).find((t) => t.url === tabUrl)!;
      const r = await chrome.runtime.sendMessage({ type: "saveLoginFromTab", tabId: tab.id });
      const all = await chrome.runtime.sendMessage({ type: "items" });
      return all.data.items.find((i: Item) => i.id === r.data.itemId).websites[0];
    }, p.url());
    assert.equal(saved.autofill, "exact");
    assert.ok(saved.url.includes(`:${PORT}`));
    await q.close();
    await p.close();
  });

  await step("Steam Guard code: filled in its field, not offered for a promo code", async () => {
    const p = await open(at("steam", "/otp"));
    await p.focus("input[name=promo_code]");
    await sleep(1200);
    assert.ok(!/one-time/i.test(await menuText(p)));
    await p.focus("input[name=auth_code]");
    await until("the code's row", async () => /one-time code/i.test(await menuText(p)));
    await p.keyboard.press("ArrowDown");
    await p.keyboard.press("Enter");
    const code = await until("a code", () => p.inputValue("input[name=auth_code]"));
    const now = Date.now();
    const valid = await Promise.all([now, now - 30_000].map(async (n) => (await totp(parseOtp(STEAM)!, n)).code));
    assert.match(code, /^[2-9BCDFGHJKMNPQRTVWXY]{5}$/);
    assert.ok(valid.includes(code));
    await p.close();
  });

  await step("a password pasted into another website: asks first, and only pastes when told to", async () => {
    const p = await open(at("evil", "/login"));
    await p.evaluate(() => {
      (window as unknown as { seen: string[] }).seen = [];
      document.addEventListener("paste", (e) => (window as unknown as { seen: string[] }).seen.push(e.clipboardData?.getData("text") ?? ""), true);
      document.addEventListener("input", (e) => (window as unknown as { seen: string[] }).seen.push((e.target as HTMLInputElement).value), true);
    });
    await copyText(p, SHOP_PW);
    await p.focus("input[name=password]");
    await p.keyboard.press("ControlOrMeta+V");
    await until("the warning", async () => /another website[\s\S]*shop\.localhost/.test(await menuText(p)));
    await shot(p, "paste-warning");
    assert.equal(await p.inputValue("input[name=password]"), "");
    assert.deepEqual(await p.evaluate(() => (window as unknown as { seen: string[] }).seen), [], "the page saw nothing");
    await sleep(500);
    await ours(p)[0].getByText("Don't paste").click();
    await sleep(500);
    assert.equal(await p.inputValue("input[name=password]"), "");
    await p.focus("input[name=password]");
    await p.keyboard.press("ControlOrMeta+V");
    await until("the warning again", async () => /another website/.test(await menuText(p)));
    await sleep(500);
    await ours(p)[0].getByText("Paste anyway").click();
    await until("pasted", async () => (await p.inputValue("input[name=password]")) === SHOP_PW);
    // on its own site, and for a password OpenPassword doesn't know: pasted as usual
    await p.goto(at("shop", "/login"));
    for (const text of [SHOP_PW, "something else entirely"]) {
      await copyText(p, text);
      await p.fill("input[name=password]", "");
      await p.focus("input[name=password]");
      await p.keyboard.press("ControlOrMeta+V");
      await until("pasted", async () => (await p.inputValue("input[name=password]")) === text);
    }
    await p.close();
  });

  await step("a Secret Key isn't pasted into a website the first time", async () => {
    const p = await open(at("evil", "/news"));
    await copyText(p, secretKey);
    await p.focus("input[name=email]");
    await sleep(800);
    await p.keyboard.press("ControlOrMeta+V");
    await until("the notice", async () => /Secret Key/.test((await ui(p)).text));
    assert.equal(await p.inputValue("input[name=email]"), "");
    await p.keyboard.press("ControlOrMeta+V");
    await until("pasted the second time", async () => (await p.inputValue("input[name=email]")) === secretKey);
    await p.close();
  });

  await step("“Sign in automatically” waits for the page's own button and doesn't press “Sign in with Google”", async () => {
    await setting({ autoSignIn: true });
    const p = await open(at("shop", "/login"));
    await p.focus("input[name=username]");
    await until("the menu", async () => /alice/.test(await menuText(p)));
    await p.keyboard.type("alice");
    await until("only alice", async () => !/bob/.test(await menuText(p)));
    await p.keyboard.press("ArrowDown");
    await p.keyboard.press("Enter");
    const post = await until("the form", () => posts.pop());
    const sent = new URLSearchParams(post.body);
    assert.deepEqual([sent.get("username"), sent.get("password"), sent.get("how")], ["alice", SHOP_PW, "password"]);
    await p.close();
    await setting({ autoSignIn: false });
  });

  await step("a site that sends the one-time code by itself gets it once", async () => {
    await setting({ autoSignIn: true });
    const p = await open(at("steam", "/code"));
    await p.focus("input[name=auth_code]");
    await until("the code", async () => /Steam/.test(await menuText(p)));
    await p.keyboard.press("ArrowDown");
    await p.keyboard.press("Enter");
    await until("the form", () => posts.length > 0);
    await sleep(2500);
    assert.equal(posts.length, 1, "sent once");
    const code = new URLSearchParams(posts.pop()!.body).get("auth_code");
    const now = Date.now();
    const codes = await Promise.all([now, now - 30_000].map(async (n) => (await totp(parseOtp(STEAM)!, n)).code));
    assert.ok(codes.includes(code!), code!);
    await p.close();
    await setting({ autoSignIn: false });
  });

  await step("“Suggest emails and usernames”: off, only sign-ins get suggestions by themselves", async () => {
    const shown = async (p: Page, sel: string) => {
      await p.focus(sel);
      return until("the menu", () => ours(p).length > 0, 4000).then(() => true, () => false);
    };
    const pages = [["/signup", "input[name=username]", false], ["/address", "input[name=email]", false], ["/login", "input[name=username]", true]] as const;
    for (const on of [true, false]) {
      await setting({ suggestUsernames: on });
      for (const [url, sel, signIn] of pages) {
        const p = await open(at("shop", url));
        assert.equal(await shown(p, sel), on || signIn, `${url} ${on}`);
        if (!on && !signIn) {
          await p.keyboard.press("ArrowDown");
          await until("the menu when asked for", () => ours(p).length > 0);
        }
        await p.close();
      }
    }
    await setting({ suggestUsernames: true });
  });

  await step("passkeys with the PRF extension: made, used, and only when the site asks", async () => {
    const p = await open(at("prf", "/home"));
    const capabilities = await p.evaluate(() => (PublicKeyCredential as unknown as { getClientCapabilities(): Promise<Record<string, boolean>> }).getClientCapabilities());
    assert.equal(capabilities["extension:prf"], true);
    /** runs in the page; ArrayBuffers come back as hex, and what isn't one as its type */
    const create = (extensions: object | undefined) =>
      p.evaluate(async (ext) => {
        const bytes = (x: unknown): unknown => (typeof x === "string" && x.startsWith("bytes:") ? new TextEncoder().encode(x.slice(6)) : x && typeof x === "object" ? Object.fromEntries(Object.entries(x).map(([k, v]) => [k, bytes(v)])) : x);
        const hex = (x: unknown): unknown => (x instanceof ArrayBuffer ? [...new Uint8Array(x)].map((b) => b.toString(16).padStart(2, "0")).join("") : x && typeof x === "object" ? Object.fromEntries(Object.entries(x).map(([k, v]) => [k, hex(v)])) : x);
        const c = (await navigator.credentials.create({
          publicKey: { rp: { name: "Prf" }, user: { id: crypto.getRandomValues(new Uint8Array(16)), name: "erin", displayName: "Erin" }, challenge: crypto.getRandomValues(new Uint8Array(32)), pubKeyCredParams: [{ type: "public-key", alg: -7 }], authenticatorSelection: { residentKey: "required" }, extensions: bytes(ext) as AuthenticationExtensionsClientInputs },
        })) as PublicKeyCredential;
        return { id: c.id, out: hex(c.getClientExtensionResults()) as any, json: (c.toJSON() as any).clientExtensionResults };
      }, extensions);
    const get = (id: string, extensions: object | undefined) =>
      p.evaluate(
        async ([id, ext]) => {
          const bytes = (x: unknown): unknown => (typeof x === "string" && x.startsWith("bytes:") ? new TextEncoder().encode(x.slice(6)) : x && typeof x === "object" ? Object.fromEntries(Object.entries(x).map(([k, v]) => [k, bytes(v)])) : x);
          const hex = (x: unknown): unknown => (x instanceof ArrayBuffer ? [...new Uint8Array(x)].map((b) => b.toString(16).padStart(2, "0")).join("") : x && typeof x === "object" ? Object.fromEntries(Object.entries(x).map(([k, v]) => [k, hex(v)])) : x);
          const raw = Uint8Array.from(atob((id as string).replace(/-/g, "+").replace(/_/g, "/")), (c) => c.charCodeAt(0));
          const c = (await navigator.credentials.get({
            publicKey: { challenge: crypto.getRandomValues(new Uint8Array(32)), allowCredentials: [{ type: "public-key", id: raw }], extensions: bytes(ext) as AuthenticationExtensionsClientInputs },
          })) as PublicKeyCredential;
          return { out: hex(c.getClientExtensionResults()) as any, json: (c.toJSON() as any).clientExtensionResults };
        },
        [id, extensions] as const,
      );
    const approve = async <T>(label: string, run: Promise<T>) => {
      run.catch(() => {});
      await clickDialog(p, label);
      return run;
    };
    const SAVE = "Save passkey";
    const USE = "Sign in";
    const made = await approve(SAVE, create({ prf: { eval: { first: "bytes:one", second: "bytes:two" } } }));
    assert.equal(made.out.prf.enabled, true);
    assert.match(made.out.prf.results.first, /^[0-9a-f]{64}$/);
    assert.notEqual(made.out.prf.results.first, made.out.prf.results.second);
    assert.equal(made.json.prf.enabled, true);
    const used = await approve(USE, get(made.id, { prf: { eval: { first: "bytes:two" }, evalByCredential: { [made.id]: { first: "bytes:one" } } } }));
    assert.deepEqual(used.out.prf, { results: { first: made.out.prf.results.first } }, "the same secret, by credential id");
    assert.equal(Buffer.from(used.json.prf.results.first, "base64url").toString("hex"), made.out.prf.results.first);
    const quiet = await approve(USE, get(made.id, undefined));
    assert.ok(!("prf" in quiet.out) && !("prf" in quiet.json), "nothing the site didn't ask for");
    const plain = await approve(SAVE, create(undefined));
    assert.ok(!("prf" in plain.out));
    const old = await approve(USE, get(plain.id, { prf: { eval: { first: "bytes:one" } } }));
    assert.deepEqual(old.out.prf, {}, "a passkey made without PRF has no results");
    const enabled = await approve(SAVE, create({ prf: {} }));
    assert.deepEqual(enabled.out.prf, { enabled: true });
    const error = (r: Promise<unknown>) => r.then(() => "none", (e: Error) => /NotSupportedError|SyntaxError/.exec(String(e))?.[0] ?? String(e));
    assert.equal(await error(create({ prf: { evalByCredential: { [made.id]: { first: "bytes:x" } } } })), "NotSupportedError");
    assert.equal(await error(get(made.id, { prf: { evalByCredential: { "not base64!": { first: "bytes:x" } } } })), "SyntaxError");
    assert.equal(await error(get(made.id, { prf: { evalByCredential: { AAAA: { first: "bytes:x" } } } })), "SyntaxError");
    await p.close();
  });

  await step("a new API key on the vendor's own page is offered once; dismissed or saved keys aren't again", async () => {
    // (every request to github.com is answered here: nothing leaves this computer)
    let body = "";
    await context.route("https://github.com/**", (r) => r.fulfill({ contentType: "text/html", body: `<!doctype html><title>Tokens</title>${body}` }));
    await context.route("https://github.example.net/**", (r) => r.fulfill({ contentType: "text/html", body: `<!doctype html><title>Tokens</title>${body}` }));
    const page = (k: string) => `<h1>Personal access tokens</h1><p>Make sure to copy your personal access token now. You won't be able to see it again!</p><div><code>${k}</code> <button aria-label="Copy token">Copy</button></div>`;
    const offered = async (p: Page, ms = 5000) => until("the prompt", async () => /Save API key/.test(await menuText(p)), ms).then(() => true, () => false);
    const keysSaved = async () => {
      const q = await popup();
      const all = await q.evaluate(async () => (await chrome.runtime.sendMessage({ type: "items" })).data.items.filter((i: Item) => i.category === "API_CREDENTIAL"));
      await q.close();
      return all as Item[];
    };
    const URL1 = "https://github.com/settings/tokens";
    body = page("ghp_" + "Ab1".repeat(12));
    let p = await open(URL1);
    assert.ok(await offered(p), "a new token");
    assert.ok(!(await menuText(p)).includes("ghp_" + "Ab1".repeat(12)), "the prompt doesn't show the key");
    await shot(p, "api-key");
    await clickDialog(p, "Save");
    const [item] = await until("the item", async () => ((await keysSaved()).length ? keysSaved() : null));
    const value = (id: string) => item.sections.flatMap((s) => s.fields).find((f) => f.id === id || f.label === id)?.value;
    assert.equal(value("credential"), "ghp_" + "Ab1".repeat(12));
    assert.match(item.title, /GitHub/);
    assert.match(item.websites[0].url, /^https:\/\/github\.com/);
    await p.close();
    p = await open(URL1);
    assert.equal(await offered(p), false, "already in the vault");
    await p.close();
    body = page("ghp_" + "Cd2".repeat(12));
    p = await open(URL1);
    assert.ok(await offered(p), "another one");
    await clickDialog(p, "Not now");
    await p.close();
    p = await open(URL1);
    assert.equal(await offered(p), false, "dismissed");
    await p.close();
    body = page("ghp_" + "Ef3".repeat(12));
    for (const url of ["https://github.example.net/settings/tokens", "https://github.com/someone/project/issues/1"]) {
      p = await open(url);
      assert.equal(await offered(p, 4000), false, url);
      await p.close();
    }
    body = page("ghp_••••••••••••••••••••••••••••••••Ef3");
    p = await open(URL1);
    assert.equal(await offered(p, 4000), false, "masked");
    await p.close();
    await setting({ offerToSaveApiKeys: false });
    body = page("ghp_" + "Ef3".repeat(12));
    p = await open(URL1);
    assert.equal(await offered(p, 4000), false, "turned off");
    await p.close();
    await setting({ offerToSaveApiKeys: true });
    assert.equal((await keysSaved()).length, 1);
    await context.unroute("https://github.com/**");
    await context.unroute("https://github.example.net/**");
  });

  await step("the sign-in bar leaves with the form, and a page that keeps changing stays usable", async () => {
    await setting({ signInBar: true });
    const p = await open(at("shop", "/spa"));
    await until("the bar", async () => /Shop/.test((await ui(p)).text));
    await p.evaluate(() => (document.getElementById("app")!.innerHTML = "<h1>Welcome back</h1>"));
    await until("the bar to go", async () => !/Shop/.test((await ui(p)).text), 6000);
    await p.close();
    const q = await open(at("shop", "/busy"));
    await until("the bar on a busy page", async () => /Shop/.test((await ui(q)).text));
    const longest = await q.evaluate(async () => {
      let last = performance.now();
      let worst = 0;
      const end = last + 4000;
      while (last < end) {
        await new Promise((r) => setTimeout(r, 0));
        const now = performance.now();
        worst = Math.max(worst, now - last);
        last = now;
      }
      return worst;
    });
    assert.ok(longest < 1000, `blocked for ${Math.round(longest)} ms`);
    await q.close();
    await setting({ signInBar: false });
  });

  await step("popup: Watchtower notes, favorites, arrow keys, and “Open and fill”", async () => {
    const q = await popup();
    await q.setViewportSize({ width: 760, height: 560 });
    await q.fill('input[aria-label="Search"]', '"shop bob"');
    await q.locator('[data-alert="reused"]').waitFor();
    await q.locator('[data-alert="weak"]').waitFor();
    await shot(q, "popup-alerts");
    await q.fill('input[aria-label="Search"]', "");
    await q.locator(".scope").click();
    await q.getByRole("option", { name: "Favorites" }).click();
    await until("one favorite", async () => (await q.locator(".pane-list .row").count()) === 1);
    await q.fill('input[aria-label="Search"]', "shop");
    await q.keyboard.press("ArrowDown");
    await until("the second result", async () => /Shop bob/.test(await q.locator(".detail-head").innerText()));
    await q.keyboard.press("ArrowUp");
    await until("the first result", async () => /Shop alice/.test(await q.locator(".detail-head").innerText()));
    const opened = context.waitForEvent("page");
    await q.locator("#open-fill").click();
    const p = await opened;
    await until("filled", async () => (await p.inputValue("input[name=password]").catch(() => "")) === SHOP_PW);
    assert.equal(await p.inputValue("input[name=username]"), "alice");
    assert.equal(posts.length, 0);
    await p.close();
  });

  await step("hidden on a site: nothing there, until “Show on all”", async () => {
    await setting({ signInBar: true });
    const p = await open(at("shop", "/login"));
    const q = await popup(p);
    await q.getByRole("button", { name: "More" }).first().click();
    await q.locator("#toggle-inline").click();
    await q.getByText("OpenPassword is hidden on").waitFor();
    await p.reload();
    await p.focus("input[name=username]");
    await sleep(3000);
    assert.equal((await ui(p)).text, "");
    assert.equal(ours(p).length, 0);
    await q.reload();
    await q.getByRole("button", { name: "More" }).first().click();
    await q.getByText("Settings", { exact: true }).click();
    await shot(q, "settings");
    await q.locator("#show-everywhere").click();
    await q.close();
    await p.reload();
    await until("the bar is back", async () => /Shop/.test((await ui(p)).text));
    await clickUi(p, "Sign in");
    await until("signed in from the bar", () => posts.pop());
    await p.close();
  });

  console.log(`\n${passed} steps passed`);
} finally {
  await context.close();
  server.close();
  second.close();
  server.closeAllConnections();
  second.closeAllConnections();
  fs.rmSync(profile, { recursive: true, force: true });
}
