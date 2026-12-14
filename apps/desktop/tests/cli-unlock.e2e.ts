/**
 * "Unlock opw with OpenPassword", for real: the CLI from apps/cli against the desktop app's socket. The approval
 * prompt is replaced (OPENPASSWORD_DESKTOP_TEST_CLI_APPROVAL); everything else is the real path, including telling
 * which program is asking.
 *
 * OPENPASSWORD_TEST_OLD_WEB=1: the server build predates the web app's `cli-unlock-key` answer; the test then hands
 * the app the account key itself (after checking that the app and opw say the server is too old).
 */
import assert from "node:assert/strict";
import { execFile, spawn } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, statSync } from "node:fs";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { after, before, describe, test } from "node:test";
import type { ElectronApplication, Page } from "playwright";
import { ApiClient, login, rawSymKey, toB64 } from "../../../packages/core/src/index.ts";
import { APP_DIR, SERVER, TEST_TMP, createAccount, hook, launch, sleep, windowMatching, type TestAccount } from "./fixtures.ts";

const skip = process.platform === "win32" ? "not supported on Windows" : false;
const OLD_WEB = !!process.env.OPENPASSWORD_TEST_OLD_WEB;
const CLI = path.join(APP_DIR, "../cli/src/main.ts");

let a: TestAccount;
let app: ElectronApplication;
let main: Page;
let prefs: Page;
let work: string;
let sock: string;
let configDir: string;

interface Result {
  status: number | null;
  stdout: string;
  stderr: string;
}

/** runs opw as a separate program, like a person's shell would (without their config or keychain) */
function opw(args: string[], env: Record<string, string> = {}): Promise<Result> {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, ["--experimental-strip-types", "--no-warnings", CLI, ...args], {
      env: { PATH: process.env.PATH!, HOME: work, OPENPASSWORD_CONFIG_DIR: configDir, OPENPASSWORD_KEYCHAIN: "0", OPENPASSWORD_DESKTOP_SOCKET: sock, ...env },
      stdio: ["ignore", "pipe", "pipe"],
    });
    let stdout = "";
    let stderr = "";
    child.stdout.on("data", (d) => (stdout += d));
    child.stderr.on("data", (d) => (stderr += d));
    const timer = setTimeout(() => child.kill(), 60_000);
    child.on("error", reject);
    child.on("close", (status) => (clearTimeout(timer), resolve({ status, stdout, stderr })));
  });
}

const sessionOf = (r: Result) => {
  const m = /^export (OPENPASSWORD_SESSION_\w+)="([^"]+)"$/m.exec(r.stdout);
  assert.ok(m, `no session: ${r.stdout}${r.stderr}`);
  return { [m[1]]: m[2] };
};

/** what the app answers to one line */
function raw(line: string): Promise<{ ok: boolean; code?: string }> {
  return new Promise((resolve, reject) => {
    const s = net.connect(sock, () => s.write(`${line}\n`));
    let buf = "";
    s.setTimeout(20_000, () => s.destroy(new Error("no answer")));
    s.on("data", (d) => (buf += d));
    s.on("error", reject);
    s.on("close", () => resolve(JSON.parse(buf || '{"ok":false,"code":"closed"}')));
  });
}

/** a client that forks after connecting, so two processes hold the connection (Python: Node can't fork) */
const FORKING_CLIENT = `
import os, signal, socket, sys, time
s = socket.socket(socket.AF_UNIX)
s.settimeout(20)
s.connect(sys.argv[1])
pid = os.fork()
if pid == 0:
    time.sleep(30)
    os._exit(0)
try:
    s.sendall(sys.argv[2].encode() + b"\\n")
    print(s.recv(4096).decode())
finally:
    os.kill(pid, signal.SIGKILL)
`;
const run = (cmd: string, args: string[]) =>
  new Promise<string>((resolve, reject) => execFile(cmd, args, { timeout: 40_000 }, (e, out) => (e ? reject(e) : resolve(out))));

const requests = () => hook<{ program: string; email: string; approved: boolean }[]>(app, "cliUnlockRequests");
const answer = (v: "approve" | "deny") => app.evaluate((_e, v) => void (process.env.OPENPASSWORD_DESKTOP_TEST_CLI_APPROVAL = v), v);

async function phase(p: string) {
  for (let i = 0; i < 200; i++) {
    if ((await hook<{ phase: string }>(app, "vaultState")).phase === p) return;
    await sleep(150);
  }
  throw new Error(`never ${p}`);
}

async function unlock() {
  await main.fill("input[aria-label=Password]", a.password);
  await main.click("button[type=submit]");
  await phase("unlocked");
}

async function accountKey() {
  const api = new ApiClient({ baseUrl: SERVER });
  const r = await login(api, { email: a.email, secretKey: a.secretKey, password: a.password }, "desktop test script");
  await api.signout().catch(() => {});
  return { userId: r.session.user.id, key: toB64(await rawSymKey(r.keys)) };
}

describe("unlocking opw with the desktop app", { skip, timeout: 300_000 }, () => {
  before(async () => {
    work = mkdtempSync(path.join(TEST_TMP, "opw-cli-unlock-"));
    configDir = path.join(work, "config");
    // Unix socket paths are limited to ~104 bytes: keep this one short
    sock = path.join(mkdtempSync(path.join(os.tmpdir(), "opw-")), "desktop.sock");
    a = await createAccount();
    ({ app } = await launch({ env: { OPENPASSWORD_DESKTOP_TEST_CLI_SOCKET: sock, OPENPASSWORD_DESKTOP_TEST_CLI_APPROVAL: "approve" } }));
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
    // opw must have signed in once with the password before the app can stand in for it
    const first = await opw(["signin", "--server", SERVER, "--email", a.email], { OPENPASSWORD_SECRET_KEY: a.secretKey, OPENPASSWORD_PASSWORD: a.password });
    assert.equal(first.status, 0, first.stderr);
  });
  after(async () => {
    await app?.close();
  });

  test("off by default: no socket, and opw asks for the password", async () => {
    assert.equal((await hook<{ enabled: boolean; running: boolean }>(app, "cliUnlockStatus")).enabled, false);
    assert.equal(existsSync(sock), false);
    const r = await opw(["signin", "--desktop"]);
    assert.notEqual(r.status, 0);
    assert.match(r.stderr, /isn't offering to unlock opw/);
    assert.match(r.stderr, /password/);
  });

  test("turned on in Desktop Settings: a socket only this user can use", async () => {
    await hook(app, "showSettingsWindow");
    prefs = await windowMatching(app, (u) => u.endsWith("/renderer/settings.html"));
    await prefs.click("#cliUnlock");
    await prefs.waitForFunction(() => /Running at/.test(document.getElementById("cli-status")!.textContent ?? ""));
    assert.equal((statSync(sock).mode & 0o777).toString(8), "600");
    assert.equal(statSync(path.dirname(sock)).mode & 0o077, 0);
  });

  test("an approved signin needs no password, and locking the app ends the session", async () => {
    if (OLD_WEB) {
      const refused = await opw(["signin", "--desktop"]);
      assert.match(refused.stderr, /web app is too old/);
      await hook(app, "setCliTestKey", (await accountKey()).key);
    }
    const before = (await requests()).length;
    const r = await opw(["signin", "--desktop"]);
    assert.equal(r.status, 0, r.stderr);
    assert.match(r.stderr, /Approved in the desktop app/);
    const env = sessionOf(r);
    const asked = (await requests()).slice(before);
    assert.equal(asked.length, 1);
    assert.equal(asked[0].email, a.email);
    assert.match(path.basename(asked[0].program), /^node/, "named by the program it runs, not by what it claims");

    const list = await opw(["vault", "list"], env);
    assert.equal(list.status, 0, list.stderr);
    assert.match(list.stdout, /Personal/);
    assert.equal((await requests()).length, before + 1, "using the session asks nothing");

    const userId = (await accountKey()).userId;
    const file = JSON.parse(readFileSync(path.join(configDir, "sessions", `${userId}.json`), "utf8"));
    assert.ok(file.desktop?.grant);

    await hook(app, "lockNow", "tray");
    await phase("locked");
    const after = await opw(["vault", "list"], env);
    assert.notEqual(after.status, 0);
    assert.match(after.stderr, /desktop app locked/);
    assert.equal(JSON.parse(readFileSync(path.join(configDir, "sessions", `${userId}.json`), "utf8")).unlocked, null);

    // locked: refused without asking anyone
    const locked = await opw(["signin", "--desktop"]);
    assert.notEqual(locked.status, 0);
    assert.match(locked.stderr, /desktop app is locked/);
    assert.equal((await requests()).length, before + 1);
    await unlock();
    assert.notEqual((await opw(["vault", "list"], env)).status, 0, "unlocking again doesn't bring it back");
  });

  test("bad requests, other accounts and shared connections are refused without asking", async () => {
    const before = (await requests()).length;
    const me = await accountKey();
    const unlockRequest = (over: object) => JSON.stringify({ v: 1, op: "unlock", server: SERVER, userId: me.userId, email: a.email, ...over });
    assert.equal((await raw("hello")).code, "invalid");
    assert.equal((await raw(JSON.stringify({ v: 1, op: "grant", id: "nope" }))).code, "revoked");
    assert.equal((await raw(unlockRequest({ userId: "someone-else" }))).code, "account");
    assert.equal((await raw(unlockRequest({ server: "https://other.example" }))).code, "account");
    // what the caller says about the account isn't what's shown: the prompt names the app's own
    await answer("approve");
    const lie = await raw(unlockRequest({ email: "trust-me@opw.example" }));
    assert.equal(lie.ok, true);
    assert.equal((await requests()).at(-1)!.email, a.email);
    const asked = (await requests()).length;
    // a second process holding the same connection: who would get the answer can't be told
    const shared = JSON.parse(await run("python3", ["-c", FORKING_CLIENT, sock, unlockRequest({})])) as { code?: string };
    assert.equal(shared.code, "unidentified");
    assert.equal((await requests()).length, asked, "nothing else was asked");
    assert.equal(asked, before + 1);
  });

  test("turning it off ends desktop sessions and removes the socket; on again doesn't restore them", async () => {
    const r = await opw(["signin", "--desktop"]);
    assert.equal(r.status, 0, r.stderr);
    const env = sessionOf(r);
    await prefs.click("#cliUnlock");
    await prefs.waitForFunction(() => document.getElementById("cliUnlock")!.getAttribute("aria-checked") === "false");
    await sleep(300);
    assert.equal(existsSync(sock), false);
    const off = await opw(["vault", "list"], env);
    assert.notEqual(off.status, 0);
    assert.match(off.stderr, /isn't running \(or unlocking opw is off\)/);
    await prefs.click("#cliUnlock");
    await prefs.waitForFunction(() => /Running at/.test(document.getElementById("cli-status")!.textContent ?? ""));
    assert.notEqual((await opw(["vault", "list"], env)).status, 0);
  });

  test("a denial is final for a while", async () => {
    await answer("deny");
    const before = (await requests()).length;
    const r = await opw(["signin", "--desktop", "--shorthand", "again"]);
    assert.notEqual(r.status, 0);
    assert.match(r.stderr, /denied in the OpenPassword desktop app/);
    await answer("approve");
    const again = await opw(["signin", "--desktop"]);
    assert.match(again.stderr, /isn't asking again yet/);
    assert.equal((await requests()).length, before + 1, "asked once");
  });
});
