/**
 * The content script's field detection and filling (src/content/fields.ts, forms.ts) on small test pages in a real
 * browser: pages other password managers have stumbled over. Needs no server and no account.
 *
 *   node --experimental-strip-types --no-warnings apps/extension/tests/fields.e2e.ts
 */
import assert from "node:assert/strict";
import http from "node:http";
import path from "node:path";
import { fileURLToPath } from "node:url";
import * as esbuild from "esbuild";
import { chromium, type Page } from "playwright";

const root = path.join(path.dirname(fileURLToPath(import.meta.url)), "..");
const bundle = await esbuild.build({
  stdin: {
    contents: `export * from "./src/content/fields.ts"; export { formFieldKind, fillForm } from "./src/content/forms.ts"; export { pickSubmit } from "./src/shared/signin.ts";`,
    resolveDir: root,
    loader: "ts",
  },
  bundle: true,
  write: false,
  format: "iife",
  globalName: "opw",
  target: "chrome120",
});
const SCRIPT = bundle.outputFiles[0].text;

const pages = new Map<string, string>();
const server = http.createServer((req, res) => {
  res.setHeader("content-type", "text/html; charset=utf-8");
  res.end(`<!doctype html><title>test</title>${pages.get(req.url ?? "/") ?? ""}`);
});
await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
const BASE = `http://127.0.0.1:${(server.address() as { port: number }).port}`;

const browser = await chromium.launch({ channel: "chromium", chromiumSandbox: true });
let passed = 0;
const step = async (name: string, fn: () => Promise<void>) => {
  await fn();
  passed++;
  console.log(`  ✓ ${name}`);
};

async function load(html: string, url = "/", sub?: { url: string; html: string }): Promise<Page> {
  pages.set(url, html);
  if (sub) pages.set(sub.url, sub.html);
  const p = await browser.newPage();
  await p.goto(BASE + url);
  for (const f of p.frames()) await f.evaluate(SCRIPT + ";globalThis.opw = opw");
  return p;
}

/** what each field with an id is, by classify() and formFieldKind() */
const kinds = (p: Page) =>
  p.evaluate(() => {
    const o = (globalThis as any).opw;
    return Object.fromEntries([...document.querySelectorAll<HTMLInputElement>("input[id]")].map((el) => [el.id, o.formFieldKind(el)?.part ?? o.classify(el)]));
  });

/** fills a login as the popup does, or from a field; returns the page's values */
const fill = (p: Page, from: string | null = null, data = { username: "alice", password: "pw-1", otp: null as string | null }) =>
  p.evaluate(
    async ([from, data]) => {
      const o = (globalThis as any).opw;
      const t = o.findTarget(from ? document.getElementById(from) : null);
      const d = data as { username: string; password: string; otp: string | null };
      if (t.username && (await o.unlock(t.username))) o.setValue(t.username, d.username);
      if (t.password && (await o.unlock(t.password))) o.setValue(t.password, d.password);
      if (d.otp && t.otp.length) o.fillOtp(t.otp, d.otp);
      return Object.fromEntries([...document.querySelectorAll<HTMLInputElement>("input[id]")].map((el) => [el.id, el.value]));
    },
    [from, data] as const,
  );

try {
  await step("identity-first sign-in: the username step, with the password field still hidden", async () => {
    for (const hide of ["display:none", "opacity:0", "position:absolute;left:-9999px", "height:0;overflow:hidden", "visibility:hidden"]) {
      const p = await load(`<form class="login"><input id="u" type="text" name="identifier"><div style="${hide}"><input id="p" type="password" name="password"></div><button>Next</button></form>`, "/signin");
      assert.equal((await kinds(p)).u, "username", hide);
      assert.deepEqual(await fill(p, "u"), { u: "alice", p: "" }, hide);
      await p.close();
    }
  });

  await step("a hidden password field on a page that isn't a sign-in is never filled", async () => {
    const p = await load(`<h1>Blog</h1><div style="opacity:0"><form><input id="u" name="user"><input id="p" type="password"></form></div><form id="search"><input id="q" name="q"></form>`, "/blog");
    assert.deepEqual(await fill(p), { u: "", p: "", q: "" });
    await p.close();
  });

  await step("usernames stay out of Client ID, newsletter, message, vendor and lead fields", async () => {
    for (const html of [
      `<form><label for="x">Client ID</label><input id="x" type="text"><label for="s">Client secret</label><input id="s" type="password"><button>Save</button></form>`,
      `<form><label for="x">Your email for our newsletter</label><input id="x" type="email" autocomplete="email"><button>Subscribe</button></form>`,
      `<form><label for="x">From</label><input id="x" type="email"><label for="t">To</label><input id="t" type="email"><textarea></textarea><button>Send</button></form>`,
      `<form><label for="x">Vendor contact</label><input id="x" type="email"><button>Add vendor</button></form>`,
      `<form><input id="x" name="lead_email" type="email"><button>Create lead</button></form>`,
    ]) {
      const p = await load(html, "/app");
      const k = await kinds(p);
      assert.ok(Object.values(k).every((v) => v !== "username"), `${html}\n${JSON.stringify(k)}`);
      assert.ok(Object.values(await fill(p)).every((v) => v === ""), html);
      await p.close();
    }
  });

  await step("a copy of the sign-in form in a hidden frame gets nothing", async () => {
    const form = `<form><input id="u" name="username"><input id="p" type="password"></form>`;
    for (const style of ["width:1px;height:1px", "opacity:0", "position:absolute;left:-5000px"]) {
      const p = await load(`<iframe src="/copy" style="${style}"></iframe>`, "/", { url: "/copy", html: form });
      const copy = p.frames().find((f) => f.url().endsWith("/copy"))!;
      assert.deepEqual(await copy.evaluate(() => { const t = (globalThis as any).opw.findTarget(null); return [!!t.username, !!t.password]; }), [false, false], style);
      await p.close();
    }
    const p = await load(`<iframe src="/shown" style="width:400px;height:200px"></iframe>`, "/", { url: "/shown", html: form });
    const shown = p.frames().find((f) => f.url().endsWith("/shown"))!;
    assert.deepEqual(await shown.evaluate(() => { const t = (globalThis as any).opw.findTarget(null); return [!!t.username, !!t.password]; }), [true, true]);
    await p.close();
  });

  await step("one-time codes digit by digit: maxlength 1, nested boxes, boxes named by digit", async () => {
    const boxes = (n: number, attrs: (i: number) => string, wrap = (s: string) => s) => Array.from({ length: n }, (_, i) => wrap(`<input id="d${i}" style="width:32px" ${attrs(i)}>`)).join("");
    for (const html of [
      `<div>${boxes(6, () => `maxlength="1" inputmode="numeric"`)}</div>`,
      `<form><div>${boxes(6, () => `maxlength="1"`, (s) => `<div><span><div>${s}</div></span></div>`)}</div></form>`,
      `<div>${boxes(6, (i) => `inputmode="numeric" aria-label="Digit ${i + 1}"`)}</div>`,
      `<div>${boxes(6, (i) => `name="otp[${i}]" type="tel"`)}</div>`,
      `<div>${boxes(6, (i) => (i ? `maxlength="1" name="code-${i}"` : `maxlength="6" name="code-0" autocomplete="one-time-code"`))}</div>`,
    ]) {
      const p = await load(`${html}<button>Verify</button>`, "/2fa");
      const v = await fill(p, "d0", { username: "", password: "", otp: "123456" });
      assert.equal(Object.values(v).join(""), "123456", html);
      assert.equal(v.d5, "6", html);
      await p.close();
    }
  });

  await step("PIN, security code and card code fields get no password; a bank's access number and PIN do", async () => {
    const none = await load(`<h1>Activate your card</h1><form><label for="a">PIN</label><input id="a" type="password" maxlength="4"><label for="b">Security code</label><input id="b" type="password" maxlength="3"><button>Activate</button></form>`, "/activate");
    assert.deepEqual(await fill(none), { a: "", b: "" });
    await none.close();
    const pay = await load(`<form><label for="n">Card number</label><input id="n"><label for="c">CVV</label><input id="c" type="password"><button>Pay</button></form>`, "/pay");
    assert.deepEqual(await fill(pay), { n: "", c: "" });
    await pay.close();
    const both = await load(`<form><input id="u" name="username"><input id="p" type="password" name="password"><label for="pin">PIN</label><input id="pin" type="password"></form>`, "/login");
    assert.deepEqual(await fill(both), { u: "alice", p: "pw-1", pin: "" });
    await both.close();
    const bank = await load(`<form><label for="u">Access number</label><input id="u"><label for="p">PIN</label><input id="p" type="password"><button>Log in</button></form>`, "/netbank");
    assert.deepEqual(await fill(bank), { u: "alice", p: "pw-1" });
    await bank.close();
  });

  await step("a lone user-number field is a sign-in's first step (access number, Norwegian ID number)", async () => {
    for (const [label, button] of [["Access number", "Log in"], ["Fødselsnummer (11 siffer)", "Logg inn"], ["Bruker-ID", "Neste"], ["Kundennummer", "Weiter"], ["שם משתמש", "כניסה"], ["ログインID", "次へ"], ["Nome utente", "Avanti"]]) {
      const p = await load(`<form><label for="u">${label}</label><input id="u" type="text"><button>${button}</button></form>`, "/login");
      assert.equal((await kinds(p)).u, "username", label);
      await p.close();
    }
  });

  await step("sign-in and 2-step pages in German, Italian, Hebrew and Japanese", async () => {
    for (const [user, pw, code] of [["Benutzername", "Passwort", "Bestätigungscode"], ["Nome utente", "Password", "Codice di verifica"], ["שם משתמש", "סיסמה", "קוד אימות"], ["ユーザー名", "パスワード", "認証コード"]]) {
      const p = await load(`<form><label for="u">${user}</label><input id="u"><label for="p">${pw}</label><input id="p" type="password"></form>`, "/a");
      assert.deepEqual(await fill(p), { u: "alice", p: "pw-1" }, user);
      await p.close();
      const q = await load(`<form><label for="c">${code}</label><input id="c" type="text"></form>`, "/b");
      assert.equal((await kinds(q)).c, "otp", code);
      await q.close();
    }
  });

  await step("loyalty card numbers get no credit card", async () => {
    const p = await load(`<form><label for="l">Loyalty card number</label><input id="l"><label for="n">Card number</label><input id="n"><label for="e">Expiry (MM/YY)</label><input id="e"></form>`, "/checkout");
    const k = await kinds(p);
    assert.deepEqual([k.l, k.n, k.e], [null, "cc-number", "cc-exp"]);
    await p.close();
  });

  await step("read-only until focused: fields and passwords are unlocked, really read-only ones left alone", async () => {
    const listener = `<script>for (const el of document.querySelectorAll("input")) { el.addEventListener("focus", () => setTimeout(() => el.removeAttribute("readonly"), 20)); el.addEventListener("blur", () => el.setAttribute("readonly", "")); }</script>`;
    for (const html of [
      `<form><input id="u" name="username" readonly onfocus="this.removeAttribute('readonly')"><input id="p" type="password" readonly onfocus="this.removeAttribute('readonly')"></form>`,
      `<form><input id="u" name="username" readonly><input id="p" type="password" readonly></form>${listener}`,
      `<form><input id="u" name="username" readonly onclick="this.readOnly=false"><input id="p" type="password" readonly onclick="this.readOnly=false"></form>`,
    ]) {
      const p = await load(html, "/login");
      assert.deepEqual(await fill(p), { u: "alice", p: "pw-1" }, html);
      await p.close();
    }
    const p = await load(`<form><input id="u" name="username" value="bob" readonly><input id="p" type="password"></form>`, "/login");
    assert.deepEqual(await fill(p), { u: "bob", p: "pw-1" });
    await p.close();
  });

  await step("a button that's only enabled after keyup", async () => {
    const p = await load(`<form><input id="u" name="username"><input id="p" type="password"><button id="go" disabled>Log in</button></form><script>document.getElementById("p").addEventListener("keyup", (e) => { document.getElementById("go").disabled = !e.target.value; });</script>`, "/login");
    await fill(p);
    assert.equal(await p.isEnabled("#go"), true);
    await p.close();
  });

  await step("a page with thousands of fields is looked through quickly", async () => {
    const p = await load(`<table>${"<tr><td><input name=cell><td><input type=text placeholder=Amount></tr>".repeat(4000)}</table><form><input id="u" type="email" name="email"><button>Sign in</button></form>`, "/sheet");
    const ms = await p.evaluate(() => {
      const start = performance.now();
      (globalThis as any).opw.standaloneUsername(document);
      (globalThis as any).opw.passwordFields();
      return performance.now() - start;
    });
    assert.ok(ms < 700, `${Math.round(ms)} ms`);
    await p.close();
  });

  console.log(`\n${passed} steps passed`);
} finally {
  await browser.close();
  server.close();
  server.closeAllConnections();
}
