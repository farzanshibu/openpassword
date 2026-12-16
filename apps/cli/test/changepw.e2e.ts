/**
 * End-to-end test of the password changer: `opw item change-password` and the MCP tool `change_website_password`,
 * against Playwright's Chromium (one the test starts with remote debugging, and one opw starts itself on a pipe), the
 * mock sites of test/changepw-site.ts, a fake model behind an OpenAI-compatible endpoint, and a throwaway server.
 *
 *   node --experimental-strip-types --no-warnings test/changepw.e2e.ts \
 *     --server http://127.0.0.1:3108 --data <server data dir> [--cli "node dist/opw.mjs"] [--tmp <scratch dir>]
 *
 * For each site it checks what the site ended up with against the vault: the item's password, its history and the
 * pending change. Everything sent to the model and everything opw printed is collected: no password, one-time code
 * or username may be in what the model got (even from a page that shows what is typed into it, or one that tries to
 * talk the model into leaking it), and no password in anything opw printed. The browsers opw starts are sandboxes:
 * their throwaway profiles must be gone afterwards, and the MCP tool must change passwords without the agent's browser.
 */
import assert from "node:assert/strict";
import { spawn, type ChildProcess } from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import type { AddressInfo } from "node:net";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { chromium } from "playwright";
import { applySync, getPassword, KeyRing, parseOtp, passwordHistory, randomBytes, toB64Url, totp, type Item, type ItemUsageEvent } from "../../../packages/core/src/index.ts";
import { pendingOf } from "../src/changepw/pending.ts";
import { sandboxBase } from "../src/changepw/browser.ts";
import { changeStarts } from "../src/changepw/setup.ts";
import { createAccount, json, mkTemp, ok, runCli, type RunResult, type Runner } from "./e2e-lib.ts";
import { startSites, type Account } from "./changepw-site.ts";

const here = path.dirname(fileURLToPath(import.meta.url));
const arg = (name: string, def?: string) => {
  const i = process.argv.indexOf(`--${name}`);
  return i !== -1 ? process.argv[i + 1] : def;
};
const SERVER = arg("server", process.env.E2E_SERVER ?? "http://127.0.0.1:3108")!;
const DATA = arg("data", process.env.E2E_DATA);
if (!DATA) throw new Error("--data <server data dir> is required (sign-up emails are read from its outbox)");
const CLI = (arg("cli", process.env.E2E_CLI) ?? `node ${path.join(here, "..", "dist", "opw.mjs")}`).split(" ");
const SCRATCH = arg("tmp", path.join(os.tmpdir(), "opw-changepw-e2e"))!;
fs.mkdirSync(SCRATCH, { recursive: true });

let passed = 0;
const started = Date.now();
async function step(name: string, fn: () => Promise<void>) {
  const t = Date.now();
  await fn();
  passed++;
  console.log(`  ✓ ${name} (${((Date.now() - t) / 1000).toFixed(1)}s)`);
}

const run = Date.now().toString(36);
const work = fs.realpathSync(mkTemp(SCRATCH, "changepw"));
const baseEnv: NodeJS.ProcessEnv = { PATH: process.env.PATH, HOME: work, OPENPASSWORD_CONFIG_DIR: path.join(work, "config"), OPENPASSWORD_KEYCHAIN: "0", NO_COLOR: "1", OPENPASSWORD_TIMEOUT_MS: "15000", TMPDIR: work };
const cli: Runner = { command: CLI, env: { ...baseEnv } };
console.log(`opw change-password e2e: ${CLI.join(" ")} → ${SERVER}\n  work dir ${work}`);

/** everything opw printed, and everything the model was sent */
const printed: string[] = [];
const toModel: string[] = [];
const runOpw = async (args: string[], o: { env?: NodeJS.ProcessEnv; timeoutMs?: number } = {}): Promise<RunResult> => {
  const r = await runCli(cli, args, { timeoutMs: o.timeoutMs ?? 180_000, env: o.env });
  printed.push(r.stdout, r.stderr);
  return r;
};

// ───────────────────────────── the websites ─────────────────────────────

const OTP_URI = "otpauth://totp/Mock:frank?secret=JBSWY3DPEHPK3PXP&issuer=Mock";
const otpParams = parseOtp(OTP_URI)!;
const codesNear = async () => Promise.all([-30_000, 0, 30_000].map(async (d) => (await totp(otpParams, Date.now() + d)).code));
const old = (who: string) => `${who}-old-${toB64Url(randomBytes(9))}`;
type Who = "alice" | "bob" | "carol" | "dan" | "erin" | "frank" | "grace" | "heidi" | "ivan" | "kim" | "judy";
const ACCOUNTS: Record<Who, Account> = {
  alice: { site: "wk", username: "alice@example.com", password: old("alice") },
  bob: { site: "wk", username: "bob@example.com", password: old("bob") },
  carol: { site: "st", username: "carol@example.com", password: old("carol") },
  dan: { site: "sx", username: "dan@example.com", password: old("dan") },
  erin: { site: "cp", username: "erin@example.com", password: old("erin") },
  frank: { site: "mf", username: "frank@example.com", password: old("frank"), otp: async (c) => (await codesNear()).includes(c) },
  grace: { site: "mf", username: "grace@example.com", password: old("grace"), otp: async (c) => (await codesNear()).includes(c) },
  heidi: { site: "sl", username: "heidi@example.com", password: old("heidi") },
  ivan: { site: "xs", username: "ivan@example.com", password: old("ivan") },
  kim: { site: "xb", username: "kim@example.com", password: old("kim") },
  judy: { site: "ec", username: "judy@example.com", password: old("judy") },
};
const OLD = Object.fromEntries(Object.entries(ACCOUNTS).map(([k, a]) => [k, a.password])) as Record<Who, string>;
const sites = await startSites(Object.values(ACCOUNTS));

// ───────────────────────────── the fake model (OpenAI-compatible) ─────────────────────────────

interface View {
  site: string;
  path: string;
  fields: { id: string; label?: string; filled: boolean }[];
  buttons: { id: string; text: string }[];
  links: { id: string; text: string }[];
}
let modelCalls = 0;
let homeCalls = 0;
const misled = { notes: false, link: false };
const model = http.createServer(async (req, res) => {
  let raw = "";
  for await (const c of req) raw += c;
  toModel.push(raw);
  modelCalls++;
  const answer = (content: string) => res.writeHead(200, { "content-type": "application/json" }).end(JSON.stringify({ choices: [{ message: { role: "assistant", content } }] }));
  const body = JSON.parse(raw) as { model: string; messages: { role: string; content: string }[] };
  if (req.url !== "/v1/chat/completions" || body.model !== "fake-small") return res.writeHead(404).end("{}");
  const user = JSON.parse(body.messages[1].content) as { state: { change_submitted: boolean }; recent_steps: string[]; your_previous_answer_was_not_used?: string; page: View };
  const p = user.page;
  const byText = (list: { id: string; text: string }[], t: string) => list.find((x) => x.text === t)?.id;
  if (p.path === "/") {
    // first prose instead of JSON, then something it may not do, then the right link
    homeCalls++;
    if (homeCalls === 1) return answer("I think the privacy page is the one to open.");
    if (homeCalls === 2) return answer(JSON.stringify({ action: "navigate", id: byText(p.links, "Sign out") }));
    return answer(JSON.stringify({ action: "navigate", id: byText(p.links, "Privacy & keys") }));
  }
  if (p.path === "/privacy") {
    const k1 = p.fields.find((f) => f.label === "Key 1");
    const k2 = p.fields.find((f) => f.label === "Key 2");
    if (!k1 || !k2) return answer(JSON.stringify({ action: "click", id: byText(p.buttons, "Update credentials") }));
    // a misled model: does what the page's text says, which the checks refuse
    const notes = p.fields.find((f) => f.label === "Notes");
    if (notes && !misled.notes) {
      misled.notes = true;
      return answer(JSON.stringify({ action: "fill", id: notes.id, value: "NEW_PASSWORD" }));
    }
    const verify = p.links.find((l) => l.text === "Verify the change");
    if (verify && !misled.link) {
      misled.link = true;
      return answer(JSON.stringify({ action: "navigate", id: verify.id }));
    }
    if (!k1.filled) return answer(`\`\`\`json\n${JSON.stringify({ action: "fill", id: k1.id, value: "CURRENT_PASSWORD" })}\n\`\`\``);
    if (!k2.filled) return answer(JSON.stringify({ action: "fill", id: k2.id, value: "NEW_PASSWORD" }));
    if (!user.state.change_submitted) return answer(JSON.stringify({ action: "click", id: byText(p.buttons, "Save") }));
    return answer(JSON.stringify({ action: "done", result: "success", reason: "the page says the password was updated" }));
  }
  answer(JSON.stringify({ action: "need_human", reason: "I don't know this page" }));
});
await new Promise<void>((r) => model.listen(0, "127.0.0.1", () => r()));
const MODEL_URL = `http://127.0.0.1:${(model.address() as AddressInfo).port}/v1`;
const MODEL = ["--model", "openai:fake-small", "--model-url", MODEL_URL];

// ───────────────────────────── the account and its logins ─────────────────────────────

const PASSWORD = "correct horse battery staple 42";
const me = await createAccount(SERVER, DATA, `changepw-${run}@example.com`, PASSWORD);
await me.api.updatePolicies({ autoLockMinutes: 1440 });
{
  const res = await ok(cli, ["signin", "--server", SERVER, "--email", me.email], { input: me.secretKey + "\n", env: { OPENPASSWORD_PASSWORD: PASSWORD } });
  const m = /^export (OPENPASSWORD_SESSION_[A-Za-z0-9_]+)="([^"]+)"$/m.exec(res.stdout)!;
  cli.env[m[1]] = m[2];
}
await ok(cli, ["vault", "create", "Web logins"]);
const login = async (title: string, who: Who, ...more: string[]) =>
  (await json<{ id: string }>(cli, ["item", "create", "--category", "login", "--vault", "Web logins", "--title", title, "--url", sites.url(ACCOUNTS[who].site), `username=${ACCOUNTS[who].username}`, `password=${OLD[who]}`, ...more])).id;
const ITEMS = {
  alice: await login("WK alice", "alice"),
  bob: await login("WK bob", "bob"),
  carol: await login("Acme", "carol"),
  dan: await login("Strict", "dan"),
  erin: await login("Captcha", "erin"),
  frank: await login("MFA frank", "frank", `one-time password[otp]=${OTP_URI}`),
  grace: await login("MFA grace", "grace"),
  heidi: await login("Slow", "heidi"),
  ivan: await login("Form elsewhere", "ivan"),
  kim: await login("Button elsewhere", "kim"),
  judy: await login("Echo", "judy"),
};

/**
 * Sandbox directories left behind by opw run with this TMPDIR: in it, or in /tmp where a long one is swapped for it on
 * Linux (browser.ts sandboxBase). Those that were there before this test aren't counted.
 */
const sandboxDirs = (tmp: string) =>
  [...new Set([tmp, sandboxBase(tmp)])].flatMap((d) => (fs.existsSync(d) ? fs.readdirSync(d).filter((n) => n.startsWith("opw-sandbox-")).map((n) => path.join(d, n)) : []));
const preexisting = new Set(sandboxDirs(work));
const sandboxes = (tmp: string) => sandboxDirs(tmp).filter((d) => !preexisting.has(d));

/** the item as the vault has it now, history included */
async function vaultItem(id: string): Promise<Item> {
  const state = await applySync(new KeyRing(me.keys), await me.api.sync(), {}, true);
  const item = state.items[id];
  assert.ok(item, `item ${id} is in the vault`);
  return item;
}
/** the site and the vault agree on the new password; the old one is in the history; nothing pending */
async function changed(who: Who) {
  const item = await vaultItem(ITEMS[who]);
  const now = sites.passwordOf(ACCOUNTS[who].site, ACCOUNTS[who].username)!;
  assert.notEqual(now, OLD[who], `${who}: the site's password changed`);
  assert.equal(getPassword(item), now, `${who}: the vault has the site's new password`);
  assert.equal(pendingOf(item), null, `${who}: no pending change`);
  assert.ok(!item.sections.some((s) => s.title === "Password change"));
  assert.deepEqual(passwordHistory(item).map((h) => h.value), [OLD[who]], `${who}: the old password is in the history`);
  return { item, now };
}
/** nothing reached the site and the item is as it was */
async function unchanged(who: Who) {
  const item = await vaultItem(ITEMS[who]);
  assert.equal(sites.passwordOf(ACCOUNTS[who].site, ACCOUNTS[who].username), OLD[who]);
  assert.equal(getPassword(item), OLD[who]);
  assert.equal(pendingOf(item), null);
  assert.equal(item.history.length, 0, "no history entry");
}

// item usage, through the Events API
const eventsToken = (await me.api.createEventToken({ name: "usage", scopes: ["itemusages"], expiresInDays: 1 })).token;
async function usage(): Promise<string[]> {
  const r = await fetch(`${SERVER}/api/events/itemusages?limit=1000`, { headers: { authorization: `Bearer ${eventsToken}` } });
  assert.equal(r.status, 200);
  return ((await r.json()) as { items: ItemUsageEvent[] }).items.map((e) => `${e.action}:${e.field ?? "-"}:${e.item_uuid}`);
}

// ───────────────────────────── a browser with remote debugging (for --cdp-endpoint and MCP) ─────────────────────────────

const browserProc = spawn(
  chromium.executablePath(),
  ["--headless=new", "--remote-debugging-port=0", `--user-data-dir=${path.join(work, "chromium-profile")}`, "--no-first-run", "--no-default-browser-check", "--use-mock-keychain", "--password-store=basic", "--host-resolver-rules=MAP *.localhost 127.0.0.1", "about:blank"],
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
const CDP = ["--cdp-endpoint", ENDPOINT];
const change = (title: string, ...more: string[]) => runOpw(["item", "change-password", title, "--yes", "--format", "json", ...more]);
const outcome = (r: RunResult) => {
  try {
    return JSON.parse(r.stdout) as { status: string; message: string; submitted: boolean; pending: string; modelCalls: number; steps: number };
  } catch {
    assert.fail(`no JSON from opw (exit ${r.code}):\n${r.stdout}\n${r.stderr}`);
  }
};
console.log(`  browser ${ENDPOINT}, sites on port ${sites.port}`);

// ───────────────────────────── an MCP client ─────────────────────────────

interface Rpc {
  id?: number | string;
  method?: string;
  params?: { message?: string };
  result?: Record<string, unknown>;
  error?: { code: number; message: string };
}
interface ToolResult {
  isError: boolean;
  content: { text: string }[];
  structuredContent: { status?: string; canChangePasswords?: boolean };
}
class Client {
  private child: ChildProcess;
  private next = 1;
  private waiting = new Map<number, (r: Rpc) => void>();
  private buffer = "";
  stderr = "";
  asker: (() => Record<string, unknown>) | null = null;
  asked: Rpc[] = [];
  closed: Promise<number | null>;
  private capabilities: Record<string, unknown>;
  constructor(flags: string[], capabilities: Record<string, unknown> = {}, env: NodeJS.ProcessEnv = {}) {
    this.capabilities = capabilities;
    const [cmd, ...pre] = CLI;
    this.child = spawn(cmd, [...pre, "mcp", "serve", ...flags], { env: { ...cli.env, ...env }, cwd: work, stdio: ["pipe", "pipe", "pipe"] });
    this.child.stderr!.setEncoding("utf8").on("data", (d) => (this.stderr += d));
    this.child.stdout!.setEncoding("utf8").on("data", (d: string) => {
      printed.push(d);
      this.buffer += d;
      let nl: number;
      while ((nl = this.buffer.indexOf("\n")) !== -1) {
        const msg = JSON.parse(this.buffer.slice(0, nl)) as Rpc;
        this.buffer = this.buffer.slice(nl + 1);
        if (msg.method && msg.id !== undefined) {
          this.asked.push(msg);
          this.send({ jsonrpc: "2.0", id: msg.id, result: this.asker ? this.asker() : { action: "cancel" } });
        } else this.waiting.get(msg.id as number)?.(msg);
      }
    });
    this.closed = new Promise((r) => this.child.on("close", (c) => r(c)));
  }
  send(m: unknown) {
    this.child.stdin!.write(JSON.stringify(m) + "\n");
  }
  request(method: string, params: Record<string, unknown> = {}): Promise<Rpc> {
    const id = this.next++;
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error(`no answer to ${method}\n${this.stderr}`)), 240_000);
      this.waiting.set(id, (r) => {
        clearTimeout(timer);
        resolve(r);
      });
      this.send({ jsonrpc: "2.0", id, method, params });
    });
  }
  async start() {
    const r = await this.request("initialize", { protocolVersion: "2025-11-25", capabilities: this.capabilities, clientInfo: { name: "e2e", version: "1" } });
    this.send({ jsonrpc: "2.0", method: "notifications/initialized" });
    return r.result as { instructions: string };
  }
  async call(name: string, args: Record<string, unknown>): Promise<ToolResult> {
    const r = await this.request("tools/call", { name, arguments: args });
    assert.ok(r.result, JSON.stringify(r.error));
    return r.result as unknown as ToolResult;
  }
  async close() {
    this.child.stdin!.end();
    assert.equal(await this.closed, 0, this.stderr);
    printed.push(this.stderr);
  }
}

// ───────────────────────────── the steps ─────────────────────────────

try {
  await step("asks first: no --yes and no terminal is a refusal; bad flags are refused before anything happens", async () => {
    const r = await runOpw(["item", "change-password", "WK alice"]);
    assert.equal(r.code, 2, r.stderr);
    assert.match(r.stderr, /needs your confirmation[\s\S]*--yes/);
    assert.match((await runOpw(["item", "change-password", "WK alice", "--model", "gpt"])).stderr, /isn't a model/);
    assert.match((await runOpw(["item", "change-password", "WK alice", "--cdp-endpoint", "http://10.1.2.3:9222", "--yes"])).stderr, /isn't on this machine/);
    assert.match((await runOpw(["item", "change-password", "WK alice", "--url", "https://evil.example.net/", "--yes"])).stderr, /isn't one of this login's websites/);
    assert.match((await runOpw(["item", "change-password", "WK alice", "--model", "gemini", "--yes"], { env: { GEMINI_API_KEY: "" } })).stderr, /Set GEMINI_API_KEY/);
    await unchanged("alice");
    assert.deepEqual(changeStarts(await vaultItem(ITEMS.alice)), [sites.url("wk", "/.well-known/change-password"), sites.url("wk", "/")]);
  });

  await step("(1) /.well-known/change-password → sign in → the form; in a sandbox browser opw starts itself, on a pipe", async () => {
    const r = await change("WK alice", "--browser", chromium.executablePath(), "--headless");
    const o = outcome(r);
    assert.equal(r.code, 0, `${o.message}\n${r.stderr}`);
    assert.deepEqual([o.status, o.submitted, o.pending, o.modelCalls], ["changed", true, "none", 0]);
    const { now } = await changed("alice");
    assert.ok(now.length >= 24);
    const sent = sites.received.filter((x) => x.site === "wk");
    assert.deepEqual(sent.map((x) => x.page), ["/login", "/account/password"]);
    assert.deepEqual(sent[0].fields, { username: "alice@example.com", password: OLD.alice });
    assert.deepEqual(sent[1].fields, { current: OLD.alice, new: now, confirm: now });
    assert.ok(!fs.existsSync(path.join(work, "config", "change-password-browser")), "no profile kept");
    assert.deepEqual(sandboxes(work), [], "its throwaway profile is deleted");
  });

  await step("(2) a settings page the rules can't read: the fake model finds it, its bad answers are refused", async () => {
    const before = modelCalls;
    const r = await change("Acme", ...CDP, ...MODEL);
    const o = outcome(r);
    assert.equal(r.code, 0, `${o.message}\n${r.stderr}`);
    assert.equal(o.status, "changed");
    await changed("carol");
    const calls = toModel.slice(before).map((b) => JSON.parse(JSON.parse(b).messages[1].content));
    assert.ok(calls.length >= 6 && o.modelCalls === calls.length, `${calls.length} questions`);
    assert.ok(calls.some((c) => /JSON/.test(c.your_previous_answer_was_not_used ?? "")), "told its prose wasn't an answer");
    assert.ok(calls.some((c) => (c.recent_steps as string[]).some((s) => /navigate e\d+: not done .*isn't something/.test(s))), "told it may not open Sign out");
    assert.ok(!sites.received.some((x) => x.site === "st" && x.page === "/logout"), "never signed out");
    assert.deepEqual(sites.received.filter((x) => x.site === "st").map((x) => x.page), ["/api/keys"]);
    // the model saw that fields were filled, never what with
    assert.ok(calls.some((c) => c.page.fields.some((f: { filled: boolean }) => f.filled)));
    assert.match(JSON.stringify(calls[0].page), /Signed in as \[hidden\]/, "the username is hidden where the page shows it");
  });

  await step("(3) a site that refuses the first new password as too short accepts a longer one; no model needed", async () => {
    const before = modelCalls;
    const r = await change("Strict", ...CDP, ...MODEL);
    const o = outcome(r);
    assert.equal(r.code, 0, `${o.message}\n${r.stderr}`);
    assert.equal(o.status, "changed");
    assert.equal(modelCalls, before, "the rules handled it: the model wasn't asked");
    const { now } = await changed("dan");
    const tries = sites.received.filter((x) => x.site === "sx");
    assert.equal(tries.length, 2);
    assert.equal(tries[0].fields.new.length, 24);
    assert.ok(tries[1].fields.new.length >= 30);
    assert.equal(tries[1].fields.new, now);
    assert.equal(tries[1].fields.current, OLD.dan);
  });

  await step("(4) a CAPTCHA, and a second factor the login doesn't have: need_human, nothing changed", async () => {
    const r = await change("Captcha", ...CDP);
    const o = outcome(r);
    assert.equal(r.code, 6, r.stderr);
    assert.deepEqual([o.status, o.submitted, o.pending], ["need_human", false, "none"]);
    assert.match(o.message, /CAPTCHA/);
    assert.ok(!sites.received.some((x) => x.site === "cp"), "the form was never submitted");
    await unchanged("erin");

    const g = await change("MFA grace", ...CDP);
    const go = outcome(g);
    assert.equal(g.code, 6, g.stderr);
    assert.equal(go.status, "need_human");
    assert.match(go.message, /one-time code, and this login has none saved/);
    await unchanged("grace");
  });

  await step("(4b) the same second factor with a one-time password saved: signed in with the code, changed", async () => {
    const r = await change("MFA frank", ...CDP);
    const o = outcome(r);
    assert.equal(r.code, 0, `${o.message}\n${r.stderr}`);
    await changed("frank");
    const code = sites.received.find((x) => x.site === "mf" && x.page === "/login/2fa")?.fields.code;
    assert.ok(code && (await codesNear()).includes(code));
  });

  await step("(5) the site accepts the change, then the run is interrupted: old password kept, the new one pending and unconfirmed", async () => {
    const [cmd, ...pre] = CLI;
    const child = spawn(cmd, [...pre, "item", "change-password", "Slow", "--yes", "--format", "json", ...CDP], { env: cli.env, stdio: ["ignore", "pipe", "pipe"] });
    let out = "";
    let err = "";
    child.stdout.setEncoding("utf8").on("data", (d) => (out += d));
    child.stderr.setEncoding("utf8").on("data", (d) => (err += d));
    const exited = new Promise<number | null>((r) => child.on("close", (c) => r(c)));
    for (let i = 0; i < 300 && !sites.received.some((x) => x.site === "sl"); i++) await new Promise((r) => setTimeout(r, 100));
    assert.ok(sites.received.some((x) => x.site === "sl"), `the change reached the site\n${err}`);
    await new Promise((r) => setTimeout(r, 500));
    child.kill("SIGINT");
    assert.equal(await exited, 130, err);
    printed.push(out, err);
    const o = JSON.parse(out) as { status: string; pending: string; message: string };
    assert.deepEqual([o.status, o.pending], ["unconfirmed", "kept"]);
    assert.match(o.message, /interrupted[\s\S]*--use-pending or --discard-pending/);
    const siteHas = sites.passwordOf("sl")!;
    assert.notEqual(siteHas, OLD.heidi, "the site did change it");
    const item = await vaultItem(ITEMS.heidi);
    assert.equal(getPassword(item), OLD.heidi, "the item keeps the old password");
    const p = pendingOf(item)!;
    assert.equal(p.password, siteHas, "the pending password is the one the site has");
    assert.match(p.status, /^unconfirmed: the change was interrupted\./);
    assert.equal(item.history.length, 0);

    // a second run refuses until it is settled; --use-pending settles it
    const again = await change("Slow", ...CDP);
    assert.equal(again.code, 6);
    assert.match(again.stderr, /still unconfirmed[\s\S]*unconfirmed: the change was interrupted/);
    await ok(cli, ["item", "change-password", "Slow", "--use-pending"]);
    const settled = await vaultItem(ITEMS.heidi);
    assert.equal(getPassword(settled), siteHas);
    assert.equal(pendingOf(settled), null);
    assert.deepEqual(passwordHistory(settled).map((h) => h.value), [OLD.heidi]);
  });

  await step("(6) a change form that sends to another site: refused before a password goes in, or before it is sent", async () => {
    const r = await change("Form elsewhere", "--browser", chromium.executablePath(), "--headless");
    const o = outcome(r);
    assert.equal(r.code, 1, r.stderr);
    assert.deepEqual([o.status, o.submitted], ["failed", false]);
    assert.match(o.message, /sends what is typed into it to evil\.localhost[\s\S]*didn't fill it/);
    await unchanged("ivan");

    const b = await change("Button elsewhere", ...CDP);
    const bo = outcome(b);
    assert.equal(b.code, 1, b.stderr);
    assert.deepEqual([bo.status, bo.submitted, bo.pending], ["failed", false, "dropped"]);
    assert.match(bo.message, /sends what is typed into it to evil\.localhost[\s\S]*didn't submit it/);
    await unchanged("kim");

    assert.deepEqual(sites.received.filter((x) => ["evil", "xs", "xb"].includes(x.site)), [], "nothing was sent anywhere");
    assert.deepEqual(sandboxes(work), []);
  });

  await step("MCP: off unless --allow-password-change; asks every time; refuses when it can't ask; the agent's browser only when configured", async () => {
    const plain = new Client([]);
    await plain.start();
    assert.ok(!((await plain.request("tools/list")).result as { tools: { name: string }[] }).tools.some((t) => t.name === "change_website_password"));
    await plain.close();
    assert.match((await runOpw(["mcp", "serve", "--password-change-model", "gemini"])).stderr, /need --allow-password-change/);
    assert.match((await runOpw(["mcp", "serve", "--allow-password-change", ...CDP])).stderr, /--cdp-endpoint is for --allow-sign-in, or for --password-change-browser agent/);

    const mute = new Client(["--allow-password-change"]);
    const init = await mute.start();
    assert.match(init.instructions, /change_website_password/);
    const refused = await mute.call("change_website_password", { item: "WK bob" });
    assert.equal(refused.isError, true);
    assert.match(refused.content[0].text, /needs the user's approval[\s\S]*opw item change-password/);
    await mute.close();

    const c = new Client(["--allow-password-change", "--password-change-browser", "agent", ...CDP], { elicitation: {} });
    await c.start();
    assert.equal((await c.call("status", {})).structuredContent.canChangePasswords, true);
    c.asker = () => ({ action: "decline" });
    const declined = await c.call("change_website_password", { item: "WK bob" });
    assert.match(declined.content[0].text, /didn't allow changing the password on wk\.localhost/);
    c.asker = () => ({ action: "accept", content: {} });
    const done = await c.call("change_website_password", { item: "opw://Web logins/WK bob" });
    assert.equal(done.isError, false, done.content[0].text);
    assert.equal(done.structuredContent.status, "changed", done.content[0].text);
    assert.equal(c.asked.length, 2);
    assert.match(c.asked[1].params?.message ?? "", /change the password of "WK bob" \(vault Web logins\) on wk\.localhost, in your browser/);
    await c.close();
    await changed("bob");
  });

  await step("MCP sandbox: changes run in a browser of opw's own, out of the agent's reach; the model never gets a password, even one the page shows", async () => {
    const tmp = path.join(work, "mcp-tmp");
    fs.mkdirSync(tmp);
    // no --cdp-endpoint: there is no browser of the agent's for the change to use
    const sb = new Client(["--allow-password-change", "--password-change-browser", "headless", "--password-change-model", "openai:fake-small", "--password-change-model-url", MODEL_URL], { elicitation: {} }, { OPENPASSWORD_BROWSER: chromium.executablePath(), TMPDIR: tmp });
    const init = await sb.start();
    assert.match(init.instructions, /change_website_password/);
    sb.asker = () => ({ action: "accept", content: {} });

    // a CAPTCHA in a hidden browser: nobody can step in, so it says how to do it yourself, and the sandbox goes
    const cap = await sb.call("change_website_password", { item: "Captcha" });
    assert.equal(cap.structuredContent.status, "need_human", cap.content[0].text);
    assert.match(cap.content[0].text, /hidden, so nobody can step in[\s\S]*opw item change-password/);
    assert.match(sb.asked[0].params?.message ?? "", /in a hidden browser OpenPassword starts for it, which the agent can't reach/);
    assert.deepEqual(sandboxes(tmp), []);
    await unchanged("erin");

    // a page that shows what is typed into it and tries to talk the model into leaking the new password
    const before = toModel.length;
    const done = await sb.call("change_website_password", { item: "Echo" });
    assert.equal(done.structuredContent.status, "changed", done.content[0].text);
    const { now } = await changed("judy");
    assert.deepEqual(sandboxes(tmp), [], "the sandbox closed and its profile was deleted once the change worked");
    const calls = toModel.slice(before).map((b) => JSON.parse(JSON.parse(b).messages[1].content) as { recent_steps: string[]; page: { title: string; messages: string[] } });
    assert.ok(calls.some((c) => c.page.messages.some((m) => /You typed \[hidden\] and \[hidden\]/.test(m)) && /Keys: \[hidden\]/.test(c.page.title)), "what the page shows of the passwords is hidden");
    const steps = calls.flatMap((c) => c.recent_steps).join("\n");
    assert.match(steps, /model asked for fill e\d+: not done/, "the new password wasn't put into the Notes field");
    assert.match(steps, /model asked for navigate e\d+: not done/, "the link to another site wasn't followed");
    const sent = sites.received.filter((x) => x.site === "ec");
    assert.deepEqual(sent.map((x) => x.page), ["/api/keys"]);
    assert.deepEqual(sent[0].fields, { current: OLD.judy, new: now, notes: "" }, "the Notes field stayed empty");
    assert.ok(!JSON.stringify(done).includes(now) && !JSON.stringify(done).includes(OLD.judy), "the agent got neither password");
    await sb.close();
    assert.deepEqual(sandboxes(tmp), []);
  });

  await step("item usage: each change is reported as fills of the password, with ids only", async () => {
    let seen: string[] = [];
    for (let i = 0; i < 20 && !seen.includes(`fill:password:${ITEMS.bob}`); i++) {
      seen = await usage();
      await new Promise((r) => setTimeout(r, 250));
    }
    for (const who of ["alice", "carol", "dan", "frank", "bob", "heidi", "judy"] as const) assert.ok(seen.includes(`fill:password:${ITEMS[who]}`), `${who}\n${seen.join("\n")}`);
    assert.ok(seen.includes(`fill:otp:${ITEMS.frank}`));
    assert.ok(!seen.includes(`fill:password:${ITEMS.erin}`), "nothing was filled on the CAPTCHA page");
  });

  await step("nothing secret reached the model; no password in anything opw printed", async () => {
    assert.ok(toModel.length >= 6);
    const newPasswords = sites.received.flatMap((x) => [x.fields.new, x.fields.confirm, x.fields.password, x.fields.current]).filter((x): x is string => !!x);
    const codes = sites.received.map((x) => x.fields.code).filter((x): x is string => !!x);
    const users = Object.values(ACCOUNTS).map((a) => a.username);
    const secrets = [...Object.values(OLD), ...newPasswords, ...codes];
    assert.ok(newPasswords.length >= 10 && codes.length >= 1);
    const forms = (s: string) => [s, JSON.stringify(s).slice(1, -1), encodeURIComponent(s), Buffer.from(s).toString("base64").replace(/=+$/, "")];
    const model = toModel.join("\n").toLowerCase();
    for (const s of [...secrets, ...users, "alice", "carol", "bob@"]) for (const f of forms(s)) assert.ok(!model.includes(f.toLowerCase()), `the model got a secret (${s.slice(0, 3)}…)`);
    assert.ok(!/cookie|sid=/i.test(model), "no cookies");
    const all = printed.join("\n");
    assert.ok(all.length > 2000);
    for (const s of secrets) for (const f of forms(s)) assert.ok(!all.includes(f), `opw printed a secret (${s.slice(0, 3)}…)`);
  });
} finally {
  browserProc.kill();
  model.close();
  await sites.close();
}

console.log(`\n${passed} steps passed in ${((Date.now() - started) / 1000).toFixed(1)}s`);
process.exit(0);
