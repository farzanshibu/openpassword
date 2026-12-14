/**
 * The OpenPassword SSH agent, for real: OpenSSH's own tools against the agent socket.
 *
 * Keys come from a test-only in-memory source (development builds with OPENPASSWORD_DESKTOP_TEST=1) because serving SSH
 * Key items needs the web app's `ssh-keys` / `ssh-private-key` answers (see README); everything else is the real
 * path: the Desktop Settings switch, the vault's lock state, the agent protocol, key parsing and signing, the
 * approval prompt (OPENPASSWORD_DESKTOP_TEST_SSH_APPROVAL replaces the Touch ID / dialog prompt), and remembered approvals.
 */
import assert from "node:assert/strict";
import { execFileSync, spawn, spawnSync, type ChildProcess } from "node:child_process";
import { mkdtempSync, readFileSync, statSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { after, before, describe, test } from "node:test";
import type { ElectronApplication, Page } from "playwright";
import { newItem } from "../../../packages/core/src/index.ts";
import { SERVER, TEST_TMP, addItemsTo, createAccount, hook, launch, sleep, windowMatching, type TestAccount } from "./fixtures.ts";

const has = (cmd: string) => spawnSync("/bin/sh", ["-c", `command -v ${cmd}`]).status === 0;
const skip = process.platform === "win32" ? "Unix sockets only" : !has("ssh-keygen") || !has("ssh-add") || !has("git") ? "needs OpenSSH and git" : false;
const SHOTS = process.env.OPENPASSWORD_TEST_SHOTS ?? "";

let a: TestAccount;
let app: ElectronApplication;
let main: Page;
let work: string;
let sock: string;
let sshd: ChildProcess | null = null;

const keys: Record<string, string> = {};
const env = () => ({ ...process.env, SSH_AUTH_SOCK: sock, GIT_CONFIG_NOSYSTEM: "1", HOME: work });
const run = (cmd: string, args: string[], opts: { input?: string; cwd?: string } = {}) => spawnSync(cmd, args, { env: env(), encoding: "utf8", timeout: 30_000, ...opts });

async function phase(p: string) {
  for (let i = 0; i < 200; i++) {
    if ((await hook<{ phase: string }>(app, "vaultState")).phase === p) return;
    await sleep(150);
  }
  throw new Error(`never ${p}`);
}

describe("SSH agent", { skip }, () => {
  before(async () => {
    work = mkdtempSync(path.join(TEST_TMP, "opw-ssh-"));
    // Unix socket paths are limited to ~104 bytes: keep this one short
    sock = path.join(mkdtempSync(path.join(os.tmpdir(), "opw-")), "agent.sock");
    for (const [name, args] of [["ed25519", ["-t", "ed25519"]], ["rsa", ["-t", "rsa", "-b", "3072"]], ["ecdsa", ["-t", "ecdsa", "-b", "256"]]] as const) {
      execFileSync("ssh-keygen", [...args, "-q", "-N", "", "-C", `${name}@opw-test`, "-f", path.join(work, name)]);
      keys[name] = path.join(work, name);
    }
    a = await createAccount();
    // real SSH Key items in the vault: the agent gets public keys and (per approved signature) private keys from the
    // vault page through the desktop bridge
    await addItemsTo(a, (vaultId, userId) =>
      ([["GitHub (Ed25519)", keys.ed25519], ["Old server (RSA)", keys.rsa], ["Work (ECDSA)", keys.ecdsa]] as const).map(([title, file]) => {
        const it = newItem("SSH_KEY", vaultId, userId);
        it.title = title;
        it.sections = it.sections.map((s) => ({ ...s, fields: s.fields.map((f) => (f.type === "sshKey" ? { ...f, value: readFileSync(file, "utf8") } : f)) }));
        return it;
      }),
    );
    ({ app } = await launch({ env: { OPENPASSWORD_DESKTOP_TEST_SSH_SOCKET: sock, OPENPASSWORD_DESKTOP_TEST_SSH_APPROVAL: "approve-remember", OPENPASSWORD_DESKTOP_TEST_SSH_UNLOCK_WAIT_MS: "1500" } }));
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
  });
  after(async () => {
    sshd?.kill();
    await app?.close();
  });

  test("turned on in Desktop Settings: socket path, config snippet, keys", async () => {
    await hook(app, "showSettingsWindow");
    const prefs = await windowMatching(app, (u) => u.endsWith("/renderer/settings.html"));
    await prefs.waitForSelector("#sshAgent");
    assert.equal(await prefs.getAttribute("#sshAgent", "aria-checked"), "false");
    await prefs.click("#sshAgent");
    await prefs.waitForFunction(() => /Running at/.test(document.getElementById("ssh-status")!.textContent ?? ""));
    assert.match((await prefs.textContent("#ssh-config")) ?? "", /IdentityAgent "/);
    await prefs.waitForFunction(() => document.querySelectorAll("#ssh-keys .key").length === 3);
    if (SHOTS) {
      await prefs.locator("#ssh-keys").scrollIntoViewIfNeeded();
      await prefs.screenshot({ path: path.join(SHOTS, "desktop-settings-ssh.png") });
    }
    const st = await hook<{ running: boolean; socketPath: string }>(app, "sshStatus");
    assert.equal(st.running, true);
    assert.equal(st.socketPath, sock);
    assert.equal((statSync(sock).mode & 0o777).toString(8), "600", "socket only for this user");
  });

  test("ssh-add -L lists the vault's keys", () => {
    const r = run("ssh-add", ["-L"]);
    assert.equal(r.status, 0, r.stderr);
    const listed = r.stdout.trim().split("\n").map((l) => l.split(" ").slice(0, 2).join(" "));
    for (const k of Object.values(keys)) assert.ok(listed.includes(readFileSync(`${k}.pub`, "utf8").split(" ").slice(0, 2).join(" ")), `${k} listed`);
    const titles = r.stdout.trim().split("\n").map((l) => l.split(" ").slice(2).join(" "));
    assert.deepEqual([...titles].sort(), ["GitHub (Ed25519)", "Old server (RSA)", "Work (ECDSA)"]);
  });

  test("ssh-keygen -Y sign through the agent: signatures verify, for every key type", () => {
    writeFileSync(path.join(work, "data.txt"), "hello from OpenPassword\n");
    writeFileSync(path.join(work, "allowed_signers"), Object.values(keys).map((k) => `test@opw ${readFileSync(`${k}.pub`, "utf8").split(" ").slice(0, 2).join(" ")}`).join("\n") + "\n");
    for (const k of Object.values(keys)) {
      const s = run("ssh-keygen", ["-Y", "sign", "-n", "file", "-f", `${k}.pub`, path.join(work, "data.txt")]);
      assert.equal(s.status, 0, `${k}: ${s.stderr}`);
      const v = run("ssh-keygen", ["-Y", "verify", "-f", path.join(work, "allowed_signers"), "-I", "test@opw", "-n", "file", "-s", path.join(work, "data.txt.sig")], { input: "hello from OpenPassword\n" });
      assert.equal(v.status, 0, v.stderr);
      assert.match(v.stdout, /Good "file" signature for test@opw/);
    }
  });

  test("git commit -S with gpg.format ssh: a verified signature", () => {
    const repo = path.join(work, "repo");
    execFileSync("git", ["init", "-q", repo], { env: env() });
    const pub = readFileSync(`${keys.ed25519}.pub`, "utf8").split(" ").slice(0, 2).join(" ");
    for (const [k, v] of [["user.name", "Test"], ["user.email", "test@opw"], ["gpg.format", "ssh"], ["user.signingkey", `key::${pub}`], ["gpg.ssh.allowedSignersFile", path.join(work, "allowed_signers")]]) execFileSync("git", ["-C", repo, "config", k, v], { env: env() });
    writeFileSync(path.join(repo, "a.txt"), "x");
    execFileSync("git", ["-C", repo, "add", "a.txt"], { env: env() });
    const c = run("git", ["-C", repo, "commit", "-S", "-q", "-m", "signed by OpenPassword"]);
    assert.equal(c.status, 0, c.stderr);
    const log = run("git", ["-C", repo, "log", "--show-signature", "-1"]);
    assert.match(log.stdout, /Good "git" signature for test@opw with ED25519 key/);
    const v = run("git", ["-C", repo, "verify-commit", "HEAD"]);
    assert.equal(v.status, 0, v.stderr);
  });

  test("approvals: asked once per app (remembered until lock), naming the app and what for", async () => {
    const log = await hook<{ client: string; key: string; purpose: string }[]>(app, "sshApprovals");
    assert.ok(log.length >= 1);
    assert.ok(log.every((x) => x.client === "ssh-keygen"), JSON.stringify(log));
    assert.ok(log.every((x) => x.purpose === "sign data (file)"), JSON.stringify(log));
    // three keys used by ssh-keygen for files → three prompts; the git commit (ssh-keygen again, Ed25519 already
    // approved for it) needed none
    assert.deepEqual(log.map((x) => x.key), ["GitHub (Ed25519)", "Old server (RSA)", "Work (ECDSA)"]);
  });

  test("an SSH login to a local sshd through the agent", { skip: !has("sshd") && !process.env.SSHD && "no sshd" }, async () => {
    const d = mkdtempSync(path.join(TEST_TMP, "opw-sshd-"));
    execFileSync("ssh-keygen", ["-q", "-t", "ed25519", "-N", "", "-f", path.join(d, "hostkey")]);
    writeFileSync(path.join(d, "authorized_keys"), readFileSync(`${keys.rsa}.pub`), { mode: 0o600 });
    const port = String(20000 + Math.floor(Math.random() * 20000));
    writeFileSync(
      path.join(d, "sshd_config"),
      [`Port ${port}`, "ListenAddress 127.0.0.1", `HostKey ${d}/hostkey`, `AuthorizedKeysFile ${d}/authorized_keys`, `PidFile ${d}/sshd.pid`, "UsePAM no", "StrictModes no", "PasswordAuthentication no", "KbdInteractiveAuthentication no"].join("\n") + "\n",
    );
    sshd = spawn("/usr/sbin/sshd", ["-D", "-e", "-f", path.join(d, "sshd_config")], { stdio: "ignore" });
    await sleep(1500);
    const r = run("ssh", ["-p", port, "-o", `IdentityAgent=${sock}`, "-o", "IdentitiesOnly=no", "-o", "StrictHostKeyChecking=no", "-o", `UserKnownHostsFile=${d}/known_hosts`, "-o", "BatchMode=yes", "-o", "LogLevel=ERROR", "-F", "/dev/null", `${os.userInfo().username}@127.0.0.1`, "echo logged-in-with-openpassword"]);
    assert.equal(r.status, 0, r.stderr);
    assert.equal(r.stdout.trim(), "logged-in-with-openpassword");
    const log = await hook<{ client: string; purpose: string }[]>(app, "sshApprovals");
    assert.ok(log.some((x) => x.client === "ssh" && /sign in to an SSH server as “/.test(x.purpose)), JSON.stringify(log));
  });

  test("denied approvals fail; locked vault: no keys, approvals forgotten", async () => {
    await app.evaluate(() => void (process.env.OPENPASSWORD_DESKTOP_TEST_SSH_APPROVAL = "deny"));
    await hook(app, "lockNow", "tray");
    await phase("locked");
    const listed = run("ssh-add", ["-L"]);
    assert.notEqual(listed.status, 0);
    assert.match(listed.stdout + listed.stderr, /no identities/);
    // unlock: approvals were forgotten, and now they're denied
    await main.fill("input[aria-label=Password]", a.password);
    await main.click("button[type=submit]");
    await phase("unlocked");
    const s = run("ssh-keygen", ["-Y", "sign", "-n", "file", "-f", `${keys.ed25519}.pub`, path.join(work, "data.txt")]);
    assert.notEqual(s.status, 0, "a denied signature fails");
    await app.evaluate(() => void (process.env.OPENPASSWORD_DESKTOP_TEST_SSH_APPROVAL = "approve-remember"));
  });

  test("turning it off removes the socket", async () => {
    const prefs = await windowMatching(app, (u) => u.endsWith("/renderer/settings.html"));
    await prefs.click("#sshAgent");
    await prefs.waitForFunction(() => document.getElementById("ssh-on")!.hidden);
    await sleep(300);
    assert.equal(spawnSync("test", ["-S", sock]).status, 1, "socket removed");
    assert.notEqual(run("ssh-add", ["-L"]).status, 0);
  });
});
