/**
 * End-to-end test of `sign_in_to_website` (opw mcp serve --allow-sign-in): a real Chromium with remote debugging,
 * a mock website (test/signin-site.ts: a one-step form, a single-page two-step sign-in with a one-time code, and a
 * sign-in that continues on another host), Playwright connected over CDP the way an agent's browser tool is, and
 * an MCP client in both protocol eras. Everything the MCP server writes is collected: no password or one-time code
 * may appear in it, and no username unless --sign-in-show-username.
 *
 *   node --experimental-strip-types --no-warnings test/signin.e2e.ts \
 *     --server http://127.0.0.1:3104 --data <server data dir> [--cli "node dist/opw.mjs"] [--tmp <scratch dir>]
 *
 * Needs Playwright's Chromium (npx playwright install chromium).
 */
import assert from "node:assert/strict";
import { spawn, type ChildProcess } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { chromium } from "playwright";
import { parseOtp, randomBytes, toB64Url, totp, type ItemUsageEvent } from "../../../packages/core/src/index.ts";
import { createAccount, json, mkTemp, ok, runCli, type Runner } from "./e2e-lib.ts";
import { startSite } from "./signin-site.ts";

const here = path.dirname(fileURLToPath(import.meta.url));
const arg = (name: string, def?: string) => {
  const i = process.argv.indexOf(`--${name}`);
  return i !== -1 ? process.argv[i + 1] : def;
};
const SERVER = arg("server", process.env.E2E_SERVER ?? "http://127.0.0.1:3104")!;
const DATA = arg("data", process.env.E2E_DATA);
if (!DATA) throw new Error("--data <server data dir> is required (sign-up emails are read from its outbox)");
const CLI = (arg("cli", process.env.E2E_CLI) ?? `node ${path.join(here, "..", "dist", "opw.mjs")}`).split(" ");
const SCRATCH = arg("tmp", path.join(os.tmpdir(), "opw-signin-e2e"))!;
fs.mkdirSync(SCRATCH, { recursive: true });

let passed = 0;
const started = Date.now();
async function step(name: string, fn: () => Promise<void>) {
  await fn();
  passed++;
  console.log(`  ✓ ${name}`);
}

const run = Date.now().toString(36);
const work = fs.realpathSync(mkTemp(SCRATCH, "signin"));
const baseEnv: NodeJS.ProcessEnv = { PATH: process.env.PATH, HOME: work, OPENPASSWORD_CONFIG_DIR: path.join(work, "config"), OPENPASSWORD_KEYCHAIN: "0", NO_COLOR: "1", OPENPASSWORD_TIMEOUT_MS: "15000", TMPDIR: work };
const cli: Runner = { command: CLI, env: { ...baseEnv } };
console.log(`opw sign-in e2e: ${CLI.join(" ")} → ${SERVER}\n  work dir ${work}`);

// ───────────────────────────── the website and the account ─────────────────────────────

const OTP_URI = "otpauth://totp/Mock:bob?secret=JBSWY3DPEHPK3PXP&issuer=Mock";
const otpParams = parseOtp(OTP_URI)!;
const codesNear = async () => Promise.all([-30_000, 0, 30_000].map(async (d) => (await totp(otpParams, Date.now() + d)).code));
const PASSWORDS = { alice: `alice-${toB64Url(randomBytes(12))}`, bob: `bob-${toB64Url(randomBytes(12))}`, carol: `carol-${toB64Url(randomBytes(12))}` };
const site = await startSite([
  { username: "alice@example.com", password: PASSWORDS.alice },
  { username: "bob@example.com", password: PASSWORDS.bob, otp: async (code) => (await codesNear()).includes(code) },
  { username: "carol@example.com", password: "not what the vault has" },
]);
const at = (p: string, host = "localhost") => `http://${host}:${site.port}${p}`;

const PASSWORD = "correct horse battery staple 42";
const alice = await createAccount(SERVER, DATA, `signin-alice-${run}@example.com`, PASSWORD);
await alice.api.updatePolicies({ autoLockMinutes: 1440 });
{
  const res = await ok(cli, ["signin", "--server", SERVER, "--email", alice.email], { input: alice.secretKey + "\n", env: { OPENPASSWORD_PASSWORD: PASSWORD } });
  const m = /^export (OPENPASSWORD_SESSION_[A-Za-z0-9_]+)="([^"]+)"$/m.exec(res.stdout)!;
  cli.env[m[1]] = m[2];
}
await ok(cli, ["vault", "create", "Agent logins"]);
const login = async (title: string, username: string, password: string, ...more: string[]) =>
  (await json<{ id: string }>(cli, ["item", "create", "--category", "login", "--vault", "Agent logins", "--title", title, "--url", at("/"), `username=${username}`, `password=${password}`, ...more])).id;
const ITEMS = {
  alice: await login("Mock one-step", "alice@example.com", PASSWORDS.alice),
  bob: await login("Mock two-step", "bob@example.com", PASSWORDS.bob, `one-time password[otp]=${OTP_URI}`),
  carol: await login("Wrong password", "carol@example.com", PASSWORDS.carol),
};

// item usage, through the Events API
const eventsToken = (await alice.api.createEventToken({ name: "usage", scopes: ["itemusages"], expiresInDays: 1 })).token;
let cursor = "";
async function newEvents(): Promise<string[]> {
  const r = await fetch(`${SERVER}/api/events/itemusages?limit=1000${cursor ? `&cursor=${cursor}` : ""}`, { headers: { authorization: `Bearer ${eventsToken}` } });
  assert.equal(r.status, 200);
  const page = (await r.json()) as { items: ItemUsageEvent[]; cursor: string };
  cursor = page.cursor;
  return page.items.map((e) => `${e.action}:${e.field ?? "-"}:${e.item_uuid}`).sort();
}

// ───────────────────────────── the browser ─────────────────────────────

const profile = path.join(work, "chromium-profile");
const browserProc = spawn(
  chromium.executablePath(),
  [
    "--headless=new",
    "--remote-debugging-port=0",
    `--user-data-dir=${profile}`,
    "--no-first-run",
    "--no-default-browser-check",
    "--use-mock-keychain",
    "--password-store=basic",
    "--disable-background-networking",
    "--disable-component-update",
    // a host that isn't this machine as far as the policy can tell, served by the mock site
    "--host-resolver-rules=MAP *.test 127.0.0.1",
    "about:blank",
  ],
  { stdio: ["ignore", "ignore", "pipe"] },
);
const devtools: string = await new Promise((resolve, reject) => {
  let err = "";
  const timer = setTimeout(() => reject(new Error(`Chromium didn't start:\n${err}`)), 30_000);
  browserProc.stderr!.on("data", (d) => {
    err += d;
    const m = /DevTools listening on (ws:\/\/\S+)/.exec(err);
    if (m) {
      clearTimeout(timer);
      resolve(m[1]);
    }
  });
});
const ENDPOINT = `http://127.0.0.1:${new URL(devtools).port}`;
// the agent's own browser connection, as a Playwright-based browser tool would have it
const browser = await chromium.connectOverCDP(ENDPOINT);
const tab = await browser.contexts()[0].newPage();
const open = async (url: string) => {
  await tab.goto(url);
  await tab.waitForSelector("input");
};
const heading = () => tab.textContent("h1");
console.log(`  browser ${ENDPOINT}, site ${at("/")}`);

// ───────────────────────────── an MCP client ─────────────────────────────

interface Rpc {
  id?: number | string;
  method?: string;
  params?: any;
  result?: any;
  error?: { code: number; message: string; data?: any };
}

/** everything any MCP server wrote, and the text of every tool result */
const everything: string[] = [];
const results: string[] = [];
/** answers questions (elicitation/create) the server asks a legacy client */
type Asker = (params: any) => Record<string, unknown>;

class Client {
  private child: ChildProcess;
  private next = 1;
  private waiting = new Map<number, (r: Rpc) => void>();
  private buffer = "";
  stderr = "";
  modern: boolean;
  capabilities: Record<string, unknown>;
  asker: Asker | null = null;
  asked: any[] = [];
  closed: Promise<number | null>;

  constructor(flags: string[], o: { modern?: boolean; capabilities?: Record<string, unknown>; cwd?: string } = {}) {
    const [cmd, ...pre] = CLI;
    this.modern = !!o.modern;
    this.capabilities = o.capabilities ?? {};
    this.child = spawn(cmd, [...pre, "mcp", "serve", ...flags], { env: { ...cli.env }, cwd: o.cwd ?? work, stdio: ["pipe", "pipe", "pipe"] });
    this.child.stderr!.setEncoding("utf8").on("data", (d) => (this.stderr += d));
    this.child.stdout!.setEncoding("utf8").on("data", (d: string) => {
      everything.push(d);
      this.buffer += d;
      let nl: number;
      while ((nl = this.buffer.indexOf("\n")) !== -1) {
        const msg = JSON.parse(this.buffer.slice(0, nl)) as Rpc;
        this.buffer = this.buffer.slice(nl + 1);
        if (msg.method && msg.id !== undefined) {
          // a request from the server: a question for the human
          this.asked.push(msg);
          const result = this.asker ? this.asker(msg.params) : { action: "cancel" };
          this.send({ jsonrpc: "2.0", id: msg.id, result });
        } else this.waiting.get(msg.id as number)?.(msg);
      }
    });
    this.closed = new Promise((r) => this.child.on("close", (c) => r(c)));
  }

  send(message: unknown) {
    this.child.stdin!.write(JSON.stringify(message) + "\n");
  }

  request(method: string, params: Record<string, unknown> = {}): Promise<Rpc> {
    const id = this.next++;
    const _meta = this.modern ? { "io.modelcontextprotocol/protocolVersion": "2026-07-28", "io.modelcontextprotocol/clientCapabilities": this.capabilities } : undefined;
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error(`no answer to ${method}\n${this.stderr}`)), 120_000);
      this.waiting.set(id, (r) => {
        clearTimeout(timer);
        this.waiting.delete(id);
        resolve(r);
      });
      this.send({ jsonrpc: "2.0", id, method, params: _meta ? { ...params, _meta } : params });
    });
  }

  async start() {
    if (this.modern) return (await this.request("server/discover")).result;
    const r = await this.request("initialize", { protocolVersion: "2025-11-25", capabilities: this.capabilities, clientInfo: { name: "e2e", version: "1" } });
    this.send({ jsonrpc: "2.0", method: "notifications/initialized" });
    return r.result;
  }

  async tools(): Promise<string[]> {
    return (await this.request("tools/list")).result.tools.map((t: { name: string }) => t.name);
  }

  /** a tools/call result, whatever it is */
  async call(name: string, args: Record<string, unknown>, extra: Record<string, unknown> = {}): Promise<any> {
    const r = await this.request("tools/call", { name, arguments: args, ...extra });
    assert.ok(r.result, `tools/call ${name}: ${JSON.stringify(r.error)}`);
    if (r.result.content) results.push(r.result.content.map((c: { text: string }) => c.text).join("\n"));
    return r.result;
  }

  async tool(name: string, args: Record<string, unknown> = {}): Promise<any> {
    const r = await this.call(name, args);
    assert.equal(r.isError, false, `${name}: ${r.content?.[0]?.text}`);
    return r.structuredContent;
  }

  async fails(name: string, args: Record<string, unknown> = {}): Promise<string> {
    const r = await this.call(name, args);
    assert.equal(r.isError, true, `${name} should have failed: ${JSON.stringify(r)}`);
    return r.content[0].text;
  }

  async close() {
    this.child.stdin!.end();
    const code = await this.closed;
    assert.equal(code, 0, `mcp serve exited ${code}\n${this.stderr}`);
    everything.push(this.stderr);
  }
}

const SIGN_IN = ["--allow-sign-in", "--cdp-endpoint", ENDPOINT];
const SIGN_IN_TOOL = "sign_in_to_website";

// ───────────────────────────── the steps ─────────────────────────────

try {
  await step("off unless --allow-sign-in; its options need it; an endpoint off this machine must be https", async () => {
    const c = new Client([]);
    await c.start();
    assert.ok(!(await c.tools()).includes(SIGN_IN_TOOL));
    assert.equal((await c.tool("status")).canSignIn, false);
    await c.close();
    const lone = await runCli(cli, ["mcp", "serve", "--sign-in-site", "localhost"], { input: "" });
    assert.notEqual(lone.code, 0);
    assert.match(lone.stderr, /need --allow-sign-in/);
    const remote = await runCli(cli, ["mcp", "serve", "--allow-sign-in", "--cdp-endpoint", "http://browser.example.com:9222"], { input: "" });
    assert.notEqual(remote.code, 0);
    assert.match(remote.stderr, /isn't on this machine/);
  });

  await step("one-step form: signed in, the site got the vault's password, the result has no values", async () => {
    const c = new Client([...SIGN_IN, "--sign-in-site", "localhost"]);
    const init = await c.start();
    assert.match(init.instructions, /sign_in_to_website/);
    assert.ok((await c.tools()).includes(SIGN_IN_TOOL));
    assert.equal((await c.tool("status")).canSignIn, true);
    await open(at("/one-step"));
    const r = await c.tool(SIGN_IN_TOOL, { tab_url: at("/one-step"), item: "Mock one-step" });
    assert.deepEqual([r.status, r.site, r.filled, r.username], ["signed_in", "localhost", ["username", "password"], undefined]);
    assert.match(r.message, /^Signed in to localhost\.$/);
    assert.equal(await heading(), "Welcome, alice@example.com");
    assert.deepEqual(site.received.at(-1), { page: "one-step", username: "alice@example.com", password: PASSWORDS.alice });
    await c.close();
  });

  await step("two steps and a one-time code in a single-page app, by opw:// reference", async () => {
    const c = new Client([...SIGN_IN, "--sign-in-site", "localhost"]);
    await c.start();
    await open(at("/two-step"));
    const r = await c.tool(SIGN_IN_TOOL, { tab_url: at("/two-step"), item: "opw://Agent logins/Mock two-step/password" });
    assert.deepEqual([r.status, r.filled], ["signed_in", ["username", "password", "otp"]]);
    assert.equal(await heading(), "Welcome, bob@example.com");
    const sent = site.received.filter((x) => x.username === "bob@example.com");
    assert.equal(sent.at(-2)?.password, PASSWORDS.bob);
    assert.ok((await codesNear()).includes(sent.at(-1)!.otp!), "a current code");
    await c.close();
  });

  await step("refusals: several logins, a wrong site, plain http, no tab, a sign-up form, an agent-given endpoint", async () => {
    const c = new Client([...SIGN_IN, "--sign-in-site", "localhost", "--sign-in-site", "127.0.0.1", "--sign-in-site", "login.example.test"]);
    await c.start();
    await open(at("/one-step"));
    assert.match(await c.fails(SIGN_IN_TOOL, { tab_url: at("/one-step") }), /3 logins are saved for localhost[\s\S]*Mock two-step/);
    await open(at("/one-step", "127.0.0.1"));
    assert.match(await c.fails(SIGN_IN_TOOL, { tab_url: at("/one-step", "127.0.0.1"), item: "Mock one-step" }), /isn't saved for 127\.0\.0\.1/);
    assert.match(await c.fails(SIGN_IN_TOOL, { tab_url: at("/one-step", "127.0.0.1") }), /No login .* is saved for 127\.0\.0\.1/);
    await open(at("/one-step", "login.example.test"));
    assert.match(await c.fails(SIGN_IN_TOOL, { tab_url: at("/one-step", "login.example.test"), item: "Mock one-step" }), /isn't using HTTPS/);
    assert.match(await c.fails(SIGN_IN_TOOL, { tab_url: "javascript:alert(1)", item: "Mock one-step" }), /isn't a web page/);
    assert.match(await c.fails(SIGN_IN_TOOL, { tab_url: at("/not-open"), item: "Mock one-step" }), /No browser tab is open/);
    await tab.goto(at("/welcome"));
    assert.match(await c.fails(SIGN_IN_TOOL, { tab_url: at("/welcome"), item: "Mock one-step" }), /no sign-in form/);
    await open(at("/signup"));
    assert.match(await c.fails(SIGN_IN_TOOL, { tab_url: at("/signup"), item: "Mock one-step" }), /asks for a new password/);
    assert.deepEqual(await tab.$$eval("input", (l) => l.map((i) => (i as HTMLInputElement).value)), ["", "", ""], "nothing filled");
    assert.match(await c.fails(SIGN_IN_TOOL, { tab_url: at("/one-step"), item: "Mock one-step", cdp_endpoint: "http://127.0.0.1:1" }), /isn't a known argument/);
    await c.close();
  });

  await step("a wrong password: the site asks again, and that is what the agent hears", async () => {
    const c = new Client([...SIGN_IN, "--sign-in-site", "localhost"]);
    await c.start();
    await open(at("/one-step"));
    const r = await c.tool(SIGN_IN_TOOL, { tab_url: at("/one-step"), item: "Wrong password" });
    assert.equal(r.status, "submitted");
    assert.match(r.message, /asked for the password again/);
    assert.equal(await tab.inputValue("#password"), "");
    await c.close();
  });

  await step("a sign-in that continues on another host stops before the password", async () => {
    const c = new Client([...SIGN_IN, "--sign-in-site", "localhost"]);
    await c.start();
    await open(at("/sso"));
    const before = site.received.length;
    const r = await c.tool(SIGN_IN_TOOL, { tab_url: at("/sso"), item: "Mock one-step" });
    assert.deepEqual([r.status, r.site, r.filled], ["stopped", "127.0.0.1", ["username"]]);
    assert.match(r.message, /continued on 127\.0\.0\.1/);
    assert.deepEqual(site.received.slice(before), [{ page: "sso", username: "alice@example.com" }]);
    assert.equal(await tab.inputValue("input[type=password]"), "", "nothing filled on the other host");
    await c.close();
  });

  await step("approval: refused with instructions when the client can't ask; asked (2025-11-25) when it can", async () => {
    const mute = new Client(SIGN_IN);
    await mute.start();
    await open(at("/one-step"));
    const why = await mute.fails(SIGN_IN_TOOL, { tab_url: at("/one-step"), item: "Mock one-step" });
    assert.match(why, /needs the user's approval[\s\S]*--sign-in-site localhost/);
    await mute.close();

    const c = new Client(SIGN_IN, { capabilities: { elicitation: {} } });
    await c.start();
    c.asker = () => ({ action: "decline" });
    assert.match(await c.fails(SIGN_IN_TOOL, { tab_url: at("/one-step"), item: "Mock one-step" }), /didn't allow/);
    assert.equal(c.asked.length, 1);
    const q = c.asked[0];
    assert.equal(q.method, "elicitation/create");
    assert.equal(q.params.mode, "form");
    assert.match(q.params.message, /sign in to localhost as alice@example\.com[\s\S]*"Mock one-step"/);
    assert.equal(q.params.requestedSchema.properties.remember.type, "boolean");

    c.asker = () => ({ action: "accept", content: { remember: false } });
    const r = await c.tool(SIGN_IN_TOOL, { tab_url: at("/one-step"), item: "Mock one-step" });
    assert.equal(r.status, "signed_in");
    await open(at("/one-step"));
    await c.tool(SIGN_IN_TOOL, { tab_url: at("/one-step"), item: "Mock one-step" });
    assert.equal(c.asked.length, 3, "asked every time without 'remember'");
    await c.close();
  });

  await step("approval (2026-07-28): input_required, answered only with the state it handed out", async () => {
    const c = new Client(SIGN_IN, { modern: true, capabilities: { elicitation: { form: {} } } });
    await c.start();
    await open(at("/one-step"));
    const args = { tab_url: at("/one-step"), item: "Mock one-step" };
    const first = await c.call(SIGN_IN_TOOL, args);
    assert.equal(first.resultType, "input_required");
    const q = first.inputRequests.approve_sign_in;
    assert.deepEqual([q.method, q.params.mode], ["elicitation/create", "form"]);
    assert.match(q.params.message, /localhost/);
    const accept = { approve_sign_in: { action: "accept", content: { remember: true } } };
    const forged = await c.call(SIGN_IN_TOOL, args, { inputResponses: accept, requestState: "made-up" });
    assert.equal(forged.resultType, "input_required", "an answer without the server's state counts for nothing");
    const other = await c.call(SIGN_IN_TOOL, { ...args, item: "Wrong password" }, { inputResponses: accept, requestState: forged.requestState });
    assert.equal(other.resultType, "input_required", "the state of one call doesn't approve another");
    const again = await c.call(SIGN_IN_TOOL, args);
    const done = await c.call(SIGN_IN_TOOL, args, { inputResponses: accept, requestState: again.requestState });
    assert.equal(done.resultType, "complete");
    assert.equal(done.structuredContent.status, "signed_in", done.content[0].text);
    const replay = await c.call(SIGN_IN_TOOL, { ...args, item: "Wrong password" }, { inputResponses: accept, requestState: again.requestState });
    assert.equal(replay.resultType, "input_required", "each state works once");
    // remembered for this login and site while the server runs
    await open(at("/one-step"));
    const later = await c.call(SIGN_IN_TOOL, args);
    assert.equal(later.resultType, "complete");
    assert.equal(later.structuredContent.status, "signed_in");
    await c.close();
  });

  await step(".openpassword/agent.json signIn narrows what the flags allow", async () => {
    const project = path.join(work, "project");
    fs.mkdirSync(path.join(project, ".openpassword"), { recursive: true });
    const config = (signIn: unknown) => fs.writeFileSync(path.join(project, ".openpassword", "agent.json"), JSON.stringify({ signIn }));
    const c = new Client([...SIGN_IN, "--sign-in-site", "localhost"], { cwd: project });
    await c.start();
    await open(at("/one-step"));
    config({ sites: ["example.org"] });
    assert.match(await c.fails(SIGN_IN_TOOL, { tab_url: at("/one-step"), item: "Mock one-step" }), /isn't in signIn\.sites/);
    config({ items: ["Agent logins/Mock two-step"] });
    assert.match(await c.fails(SIGN_IN_TOOL, { tab_url: at("/one-step"), item: "Mock one-step" }), /isn't in signIn\.items/);
    config({ sites: ["localhost"], items: ["Agent logins/Mock one-step"] });
    assert.equal((await c.tool(SIGN_IN_TOOL, { tab_url: at("/one-step"), item: "Mock one-step" })).status, "signed_in");
    config({ site: ["typo"] });
    assert.match(await c.fails(SIGN_IN_TOOL, { tab_url: at("/one-step"), item: "Mock one-step" }), /invalid: unknown key "site"/);
    await c.close();
  });

  await step("--sign-in-show-username names the account", async () => {
    const c = new Client([...SIGN_IN, "--sign-in-site", "localhost", "--sign-in-show-username"]);
    await c.start();
    await open(at("/one-step"));
    const r = await c.tool(SIGN_IN_TOOL, { tab_url: at("/one-step"), item: "Mock one-step" });
    assert.equal(r.username, "alice@example.com");
    assert.match(r.message, /Signed in to localhost as alice@example\.com/);
    results.pop(); // the only result allowed to name the user
    await c.close();
  });

  await step("item usage is reported as fills, with ids only", async () => {
    let seen: string[] = [];
    for (let i = 0; i < 20 && !seen.includes(`fill:otp:${ITEMS.bob}`); i++) {
      seen = [...seen, ...(await newEvents())];
      await new Promise((r) => setTimeout(r, 250));
    }
    assert.ok(seen.includes(`fill:password:${ITEMS.alice}`), seen.join("\n"));
    assert.ok(seen.includes(`fill:password:${ITEMS.bob}`));
    assert.ok(seen.includes(`fill:otp:${ITEMS.bob}`));
    assert.ok(seen.includes(`fill:username:${ITEMS.alice}`), "the sign-in that stopped after the username");
    assert.ok(seen.every((e) => e.startsWith("fill:")), seen.join("\n"));
  });

  await step("no password or one-time code in anything the server wrote; no username in a result unless allowed", async () => {
    const all = everything.join("\n");
    assert.ok(all.length > 5000);
    const codes = site.received.map((x) => x.otp).filter((x): x is string => !!x);
    assert.ok(codes.length >= 1);
    for (const secret of [...Object.values(PASSWORDS), ...codes]) {
      for (const form of [secret, JSON.stringify(secret).slice(1, -1), Buffer.from(secret).toString("base64").replace(/=+$/, ""), encodeURIComponent(secret)]) {
        assert.ok(!all.includes(form), `the output contains a secret (${secret.slice(0, 3)}…)`);
      }
    }
    for (const r of results) for (const user of ["alice@example.com", "bob@example.com", "carol@example.com"]) assert.ok(!r.includes(user), `a result names ${user}:\n${r}`);
    assert.ok(results.length > 15);
  });
} finally {
  await browser.close().catch(() => {});
  browserProc.kill();
  await site.close();
}

console.log(`\n${passed} steps passed in ${((Date.now() - started) / 1000).toFixed(1)}s`);
process.exit(0);
