/**
 * The OpenPassword SSH agent, for real: OpenSSH's own tools against the agent socket.
 *
 * Keys come from a test-only in-memory source (development builds with OPENPASSWORD_DESKTOP_TEST=1) because serving SSH
 * Key items needs the web app's `ssh-keys` / `ssh-private-key` answers (see README); everything else is the real
 * path: the Desktop Settings switch, the vault's lock state, the agent protocol, key parsing and signing, the
 * approval prompt (OPENPASSWORD_DESKTOP_TEST_SSH_APPROVAL replaces the Touch ID / dialog prompt), remembered approvals,
 * the configuration file, per-host public keys and the activity log. Also servers from items (terminal, ssh-config,
 * Include), the check of private keys on disk, expiry notifications and Quick Access suggestions.
 *
 * OPENPASSWORD_TEST_OLD_WEB=1: the server build predates vault names in the `ssh-keys` answer.
 */
import assert from "node:assert/strict";
import { execFileSync, spawn, spawnSync, type ChildProcess } from "node:child_process";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, statSync, symlinkSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { after, before, describe, test } from "node:test";
import type { ElectronApplication, Page } from "playwright";
import { newItem, newWebsite } from "../../../packages/core/src/index.ts";
import { SERVER, TEST_TMP, addItemsTo, createAccount, fetchItems, hook, launch, sleep, windowMatching, type TestAccount } from "./fixtures.ts";

const has = (cmd: string) => spawnSync("/bin/sh", ["-c", `command -v ${cmd}`]).status === 0;
const skip = process.platform === "win32" ? "Unix sockets only" : !has("ssh-keygen") || !has("ssh-add") || !has("git") ? "needs OpenSSH and git" : false;
const SHOTS = process.env.OPENPASSWORD_TEST_SHOTS ?? "";

let a: TestAccount;
let app: ElectronApplication;
let main: Page;
let work: string;
let sock: string;
let sshd: ChildProcess | null = null;
let sshdPort = "";
let opwHome = "";
let sshHome = "";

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
    opwHome = path.join(work, "dot-openpassword");
    // Unix socket paths are limited to ~104 bytes: keep this one short
    sock = path.join(mkdtempSync(path.join(os.tmpdir(), "opw-")), "agent.sock");
    for (const [name, args] of [["ed25519", ["-t", "ed25519"]], ["rsa", ["-t", "rsa", "-b", "3072"]], ["ecdsa", ["-t", "ecdsa", "-b", "256"]]] as const) {
      execFileSync("ssh-keygen", [...args, "-q", "-N", "", "-C", `${name}@opw-test`, "-f", path.join(work, name)]);
      keys[name] = path.join(work, name);
    }
    sshHome = path.join(work, "dot-ssh");
    mkdirSync(sshHome, { mode: 0o700 });
    sshdPort = has("/usr/sbin/sshd") ? String(20000 + Math.floor(Math.random() * 20000)) : "";
    a = await createAccount();
    // real SSH Key items in the vault: the agent gets public keys and (per approved signature) private keys from the
    // vault page through the desktop bridge
    await addItemsTo(a, (vaultId, userId) =>
      ([["GitHub (Ed25519)", keys.ed25519], ["Old server (RSA)", keys.rsa], ["Work (ECDSA)", keys.ecdsa]] as const).map(([title, file]) => {
        const it = newItem("SSH_KEY", vaultId, userId);
        it.title = title;
        it.sections = it.sections.map((s) => ({ ...s, fields: s.fields.map((f) => (f.type === "sshKey" ? { ...f, value: readFileSync(file, "utf8") } : f)) }));
        // the servers each key is for, and addresses someone else could have put into a shared item
        it.websites = (title === "Old server (RSA)" ? [`ssh://${os.userInfo().username}@127.0.0.1:${sshdPort || 22}`] : title.startsWith("GitHub") ? ["ssh://git@github.com", "ssh://-oProxyCommand=touch%20x", "ssh://a;b", "ssh://h\nHost *"] : []).map((u) => newWebsite(u));
        return it;
      }),
    );
    await addItemsTo(a, (vaultId, userId) => {
      const server = { ...newItem("SERVER", vaultId, userId), title: "Database host", websites: [newWebsite("ssh://db.example")] };
      const visa = { ...newItem("SECURE_NOTE", vaultId, userId), title: "Visa for Japan" };
      visa.sections[0].fields.push({ id: "exp", type: "date", label: "valid until", value: new Date(Date.now() + 40 * 864e5).toISOString().slice(0, 10), alertDays: 60 });
      return [server, visa];
    });
    ({ app } = await launch({ env: { OPENPASSWORD_DESKTOP_TEST_SSH_SOCKET: sock, OPENPASSWORD_DESKTOP_TEST_SSH_APPROVAL: "approve-remember", OPENPASSWORD_DESKTOP_TEST_SSH_UNLOCK_WAIT_MS: "1500", OPENPASSWORD_DESKTOP_TEST_HOME: opwHome, OPENPASSWORD_DESKTOP_TEST_SSH_DIR: sshHome } }));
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
    const port = sshdPort;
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

  test("the activity log: who, which key, what for, allowed or denied — no key material; clearable", async () => {
    const log = await hook<{ client: string; key: string; purpose: string; result: string; remembered?: boolean; fingerprint: string }[]>(app, "sshActivity");
    assert.ok(log.some((x) => x.result === "allowed" && x.client === "ssh-keygen" && x.purpose === "sign data (file)"), JSON.stringify(log));
    assert.ok(log.some((x) => x.result === "allowed" && x.remembered && x.purpose === "sign a Git commit or tag"), JSON.stringify(log));
    assert.ok(log.some((x) => x.result === "denied"), JSON.stringify(log));
    assert.ok(log.every((x) => x.fingerprint.startsWith("SHA256:")));
    const userData = await app.evaluate(({ app }) => app.getPath("userData"));
    const file = path.join(userData, "ssh-activity.json");
    assert.ok(!/PRIVATE KEY/.test(readFileSync(file, "utf8")));
    assert.equal(statSync(file).mode & 0o077, 0);
    const prefs = await windowMatching(app, (u) => u.endsWith("/renderer/settings.html"));
    await prefs.waitForFunction(() => document.querySelectorAll("#activity .entry").length > 3);
    if (SHOTS) {
      await prefs.locator("#activity").scrollIntoViewIfNeeded();
      await prefs.screenshot({ path: path.join(SHOTS, "desktop-settings-ssh-activity.png") });
    }
    await prefs.click("#activity-clear");
    await prefs.waitForFunction(() => !document.querySelector("#activity .entry"));
    assert.deepEqual(await hook(app, "sshActivity"), []);
  });

  const listed = () => {
    const r = run("ssh-add", ["-L"]);
    return r.status === 0 ? r.stdout.trim().split("\n").map((l) => l.split(" ").slice(2).join(" ")) : [];
  };

  test("a configuration file picks the keys and their order; one others can write is refused", async () => {
    const file = path.join(opwHome, "ssh-agent.json");
    const prefs = await windowMatching(app, (u) => u.endsWith("/renderer/settings.html"));
    await prefs.click("#ssh-config-create");
    await prefs.waitForFunction(() => /Offering 3 of 3/.test(document.getElementById("ssh-config-state")!.textContent ?? ""));
    assert.equal(statSync(file).mode & 0o777, 0o600);
    assert.equal(listed().length, 3);

    writeFileSync(file, JSON.stringify({ keys: [{ item: "Work (ECDSA)" }, { item: "github (ed25519)" }, { item: "gone" }] }));
    assert.deepEqual(listed(), ["Work (ECDSA)", "GitHub (Ed25519)"]);
    // a key that isn't offered can't sign either (the public key alone: ssh-keygen would else read the private key file)
    const onlyPub = path.join(work, "rsa-only.pub");
    writeFileSync(onlyPub, readFileSync(`${keys.rsa}.pub`), { mode: 0o600 });
    assert.notEqual(run("ssh-keygen", ["-Y", "sign", "-n", "file", "-f", onlyPub, path.join(work, "allowed_signers")]).status, 0);

    writeFileSync(file, JSON.stringify({ keys: [{ vault: "Personal", item: "Old server (RSA)" }] }));
    // an older web app doesn't say which vault a key is in: nothing is offered rather than the wrong keys
    assert.deepEqual(listed(), process.env.OPENPASSWORD_TEST_OLD_WEB ? [] : ["Old server (RSA)"]);

    writeFileSync(file, JSON.stringify({ keys: [{ item: "Work (ECDSA)" }] }));
    chmodSync(file, 0o666);
    assert.deepEqual(listed(), []);
    const st = await hook<{ config: { state: string; error: string } }>(app, "sshStatus");
    assert.equal(st.config.state, "error");
    assert.match(st.config.error, /Other users can write to it/);
    chmodSync(file, 0o600);
    assert.deepEqual(listed(), ["Work (ECDSA)"]);
    writeFileSync(file, "{ nonsense");
    assert.deepEqual(listed(), []);
    rmSync(file);
    assert.equal(listed().length, 3);
  });

  test("one key for one host: a public key file and an ssh_config entry that ssh accepts", async () => {
    const prefs = await windowMatching(app, (u) => u.endsWith("/renderer/settings.html"));
    await prefs.click("#activity-clear").catch(() => {});
    await prefs.waitForSelector("#host-key option", { state: "attached" });
    await prefs.selectOption("#host-key", { label: "Old server (RSA)" });
    await prefs.fill("#host", "bad host");
    await prefs.click("#host-form button");
    await prefs.waitForSelector("#host-error:not([hidden])");
    await prefs.fill("#host", "127.0.0.1");
    await prefs.click("#host-form button");
    await prefs.waitForSelector("#host-snippet-box:not([hidden])");
    const snippet = (await prefs.textContent("#host-snippet"))!;
    assert.match(snippet, /^Host 127\.0\.0\.1\n  IdentityAgent .*\n  IdentityFile .*old-server-rsa-.*\.pub\n  IdentitiesOnly yes\n$/);
    const pubFile = /IdentityFile "?([^"\n]+)"?/.exec(snippet)![1];
    assert.equal(readFileSync(pubFile, "utf8").trim(), readFileSync(`${keys.rsa}.pub`, "utf8").split(" ").slice(0, 2).join(" "));
    if (sshdPort) {
      const config = path.join(work, "ssh_config");
      writeFileSync(config, snippet, { mode: 0o600 });
      await app.evaluate(() => void (process.env.OPENPASSWORD_DESKTOP_TEST_SSH_APPROVAL = "approve"));
      const r = run("ssh", ["-F", config, "-p", sshdPort, "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null", "-o", "BatchMode=yes", "-o", "LogLevel=ERROR", `${os.userInfo().username}@127.0.0.1`, "echo one-key"]);
      assert.equal(r.status, 0, r.stderr);
      assert.equal(r.stdout.trim(), "one-key");
      const log = await hook<{ key: string }[]>(app, "sshActivity");
      assert.deepEqual([...new Set(log.map((x) => x.key))], ["Old server (RSA)"], "only that key was offered and used");
    }
  });

  const settingsPage = () => windowMatching(app, (u) => u.endsWith("/renderer/settings.html"));
  const shot = async (page: Page, name: string, selector: string) => {
    if (!SHOTS) return;
    for (const scheme of ["light", "dark"] as const) {
      await page.emulateMedia({ colorScheme: scheme });
      await page.locator(selector).scrollIntoViewIfNeeded();
      await page.screenshot({ path: path.join(SHOTS, `${name}-${scheme}.png`) });
    }
    await page.emulateMedia({ colorScheme: null });
  };

  test("servers from items: opened in a terminal, hostile addresses never listed", async () => {
    const prefs = await settingsPage();
    await prefs.waitForFunction(() => document.querySelectorAll("#hosts .key").length === 3);
    assert.deepEqual((await prefs.locator("#hosts .mono").allTextContents()).sort(), [`ssh://${os.userInfo().username}@127.0.0.1:${sshdPort || 22}`, "ssh://db.example", "ssh://git@github.com"].sort());
    await prefs.getByRole("button", { name: "Open ssh://git@github.com" }).click();
    let plan: { command: string; args: string[] } | null = null;
    for (let i = 0; i < 40 && !(plan = await hook(app, "lastTerminalPlan")); i++) await sleep(100);
    if (process.platform === "darwin") assert.deepEqual(plan, { command: "/usr/bin/open", args: ["-b", "com.apple.Terminal", "ssh://git@github.com"] });
    // the person's own terminal: a command line of separate words
    await prefs.selectOption("#sshTerminal", "custom");
    await prefs.fill("#terminal-command", "sh -c '{ssh} x'");
    await prefs.click("#terminal-form button");
    await prefs.waitForSelector("#terminal-error:not([hidden])");
    await prefs.fill("#terminal-command", "wezterm start -- {ssh}");
    await prefs.click("#terminal-form button");
    await prefs.waitForSelector("#terminal-error", { state: "hidden" });
    await prefs.getByRole("button", { name: "Open ssh://git@github.com" }).click();
    for (let i = 0; i < 40 && plan?.command !== "wezterm"; i++, plan = await hook(app, "lastTerminalPlan")) await sleep(100);
    assert.deepEqual(plan!.args.slice(0, 3), ["start", "--", "ssh"]);
    assert.deepEqual(plan!.args.slice(-4), ["-l", "git", "--", "github.com"]);
    assert.ok(plan!.args.includes("-oIdentitiesOnly=yes"));
    await shot(prefs, "ssh-servers", "#terminal-form");
  });

  test("each server gets its own key: the file, the Include line (asked, with a backup), a real login", async () => {
    const prefs = await settingsPage();
    const file = path.join(opwHome, "ssh-config");
    await prefs.click("#sshHostConfig");
    for (let i = 0; i < 50 && !existsSync(file); i++) await sleep(100);
    const text = readFileSync(file, "utf8");
    assert.equal(statSync(file).mode & 0o777, 0o600);
    assert.match(text, /^Host github\.com\n  User git\n/m);
    assert.ok(!text.includes("db.example"), "no key is saved with that one");
    if (sshdPort) {
      const r = run("ssh", ["-F", file, "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null", "-o", "BatchMode=yes", "-o", "LogLevel=ERROR", "127.0.0.1", "echo own-key"]);
      assert.equal(r.stdout.trim(), "own-key", r.stderr);
    }
    const config = path.join(sshHome, "config");
    writeFileSync(config, "Host *\n  ServerAliveInterval 30\n", { mode: 0o640 });
    // not without asking
    await app.evaluate(() => void (process.env.OPENPASSWORD_DESKTOP_TEST_SSH_INCLUDE = "deny"));
    await prefs.click("#include-add");
    await sleep(500);
    assert.equal(readFileSync(config, "utf8"), "Host *\n  ServerAliveInterval 30\n");
    await app.evaluate(() => void (process.env.OPENPASSWORD_DESKTOP_TEST_SSH_INCLUDE = "approve"));
    await prefs.click("#include-add");
    await prefs.waitForSelector("#include-add", { state: "hidden" });
    assert.match(readFileSync(config, "utf8"), /^# .*\nInclude .*ssh-config\n\nHost \*\n  ServerAliveInterval 30\n$/);
    assert.equal(statSync(config).mode & 0o777, 0o640);
    const backup = readdirSync(sshHome).find((n) => n.startsWith("config.before-openpassword-"))!;
    assert.equal(readFileSync(path.join(sshHome, backup), "utf8"), "Host *\n  ServerAliveInterval 30\n");
    await shot(prefs, "ssh-config", "#include-block");
    await prefs.click("#sshHostConfig");
    for (let i = 0; i < 50 && existsSync(file); i++) await sleep(100);
    assert.ok(!existsSync(file), "turned off: our file goes");
  });

  test("a link isn't written through", async () => {
    const prefs = await settingsPage();
    await prefs.click("#sshHostConfig");
    await prefs.waitForSelector("#include-block:not([hidden])");
    const config = path.join(sshHome, "config");
    const target = path.join(work, "dotfiles-config");
    writeFileSync(target, "Host x\n");
    rmSync(config);
    symlinkSync(target, config);
    await prefs.waitForTimeout(400);
    await prefs.evaluate(() => (document.getElementById("include-add") as HTMLButtonElement).click());
    await prefs.getByText(/is a link to another file/).waitFor();
    assert.equal(readFileSync(target, "utf8"), "Host x\n");
    rmSync(config);
    await prefs.click("#sshHostConfig");
  });

  test("private keys in ~/.ssh: found when asked, imported on a click, files left alone", async () => {
    const prefs = await settingsPage();
    execFileSync("ssh-keygen", ["-q", "-t", "ed25519", "-N", "", "-C", "laptop key", "-f", path.join(sshHome, "id_new")]);
    execFileSync("ssh-keygen", ["-q", "-t", "rsa", "-b", "2048", "-N", "a passphrase", "-f", path.join(sshHome, "id_locked")]);
    writeFileSync(path.join(sshHome, "id_known"), readFileSync(keys.ed25519), { mode: 0o644 });
    symlinkSync(keys.rsa, path.join(sshHome, "elsewhere"));
    assert.equal(await prefs.locator("#disk-block").isVisible(), false, "nothing is looked at before it's asked for");
    await prefs.click("#disk-check");
    const row = (name: string) => prefs.locator("#disk-keys .key", { has: prefs.getByText(name, { exact: true }) });
    await row("id_new").waitFor();
    assert.match((await row("id_known").textContent())!, /No passphrase.*Others on this computer can read it.*In your vault/);
    assert.match((await row("id_locked").textContent())!, /Has a passphrase.*Shorter than/);
    assert.match((await prefs.textContent("#disk-summary"))!, /3 private keys, 2 without a passphrase.*elsewhere/);
    assert.ok(!(await prefs.content()).includes("PRIVATE KEY"));
    await shot(prefs, "ssh-disk", "#disk-keys");
    await row("id_new").getByRole("button").click();
    await prefs.waitForFunction(() => /In your vault/.test([...document.querySelectorAll("#disk-keys .key")].find((k) => /id_new/.test(k.textContent!))?.textContent ?? ""));
    const saved = (await fetchItems(a)).find((i) => i.title === "laptop key")!;
    assert.equal(saved.category, "SSH_KEY");
    assert.equal(saved.sections.flatMap((x) => x.fields).find((f) => f.type === "sshKey")!.value, readFileSync(path.join(sshHome, "id_new"), "utf8"));
    assert.ok(existsSync(path.join(sshHome, "id_new")));
  });

  test("time-limited approvals: asked again once the time is over", async () => {
    const prefs = await settingsPage();
    await app.evaluate(() => void Object.assign(process.env, { OPENPASSWORD_DESKTOP_TEST_SSH_APPROVAL: "approve-remember", OPENPASSWORD_DESKTOP_TEST_SSH_HOUR_MS: "3000" }));
    await prefs.selectOption("#sshApproval", "1h");
    await sleep(400);
    const asked = async () => (await hook<unknown[]>(app, "sshApprovals")).length;
    const sign = () => assert.equal(run("ssh-keygen", ["-Y", "sign", "-n", "file", "-f", `${keys.ecdsa}.pub`, path.join(work, "allowed_signers")], { input: "y\n" }).status, 0);
    const before = await asked();
    sign();
    sign();
    assert.equal(await asked(), before + 1);
    await sleep(3200);
    sign();
    assert.equal(await asked(), before + 2);
    await prefs.selectOption("#sshApproval", "app");
  });

  test("once for all apps: one approval for a key covers every program here, for that key only", { skip: !has("sshd") && !process.env.SSHD && "no sshd" }, async () => {
    const prefs = await settingsPage();
    const asked = async () => (await hook<{ client: string; key: string }[]>(app, "sshApprovals")).map((x) => `${x.client}: ${x.key}`);
    const sign = (key: string) => assert.equal(run("ssh-keygen", ["-Y", "sign", "-n", "file", "-f", `${key}.pub`, path.join(work, "allowed_signers")], { input: "y\n" }).status, 0);
    const signIn = () => {
      const r = run("ssh", ["-p", sshdPort, "-o", `IdentityAgent=${sock}`, "-o", "IdentitiesOnly=yes", "-i", `${keys.rsa}.pub`, "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null", "-o", "BatchMode=yes", "-o", "LogLevel=ERROR", "-F", "/dev/null", `${os.userInfo().username}@127.0.0.1`, "true"]);
      assert.equal(r.status, 0, r.stderr);
    };
    const choose = async (v: string) => {
      await prefs.check(`input[name=approval][value=${v}]`);
      await prefs.waitForFunction((x) => document.querySelector<HTMLInputElement>(`input[name=approval][value=${x}]`)!.checked, v);
      await sleep(300);
      return (await asked()).length;
    };
    let n = await choose("all");
    sign(keys.rsa);
    signIn();
    assert.deepEqual((await asked()).slice(n), ["ssh-keygen: Old server (RSA)"], "ssh didn't have to ask");
    sign(keys.ecdsa);
    assert.deepEqual((await asked()).slice(n + 1), ["ssh-keygen: Work (ECDSA)"], "another key does");
    // back to once per app: what was approved for all is forgotten
    n = await choose("app");
    signIn();
    sign(keys.rsa);
    signIn();
    assert.deepEqual((await asked()).slice(n), ["ssh: Old server (RSA)", "ssh-keygen: Old server (RSA)"]);
    n = await choose("always");
    assert.equal(await prefs.isVisible("#approval-time"), false);
    sign(keys.rsa);
    sign(keys.rsa);
    assert.equal((await asked()).length, n + 2);
    await choose("app");
  });

  test("expiry notifications: off by default, without titles unless chosen, once", async () => {
    const prefs = await settingsPage();
    const shown = () => hook<{ title: string; body: string }[]>(app, "expiryNotices");
    await hook(app, "checkExpiring");
    assert.deepEqual(await shown(), []);
    await prefs.selectOption("#expiryNotifications", "count");
    for (let i = 0; i < 50 && !(await shown()).length; i++) await sleep(100);
    assert.equal((await shown())[0].title, "1 item needs attention");
    assert.ok(!JSON.stringify(await shown()).includes("Visa for Japan"));
    await hook(app, "checkExpiring");
    assert.equal((await shown()).length, 1, "not again");
    await prefs.selectOption("#expiryNotifications", "off");
    await prefs.selectOption("#expiryNotifications", "titles");
    for (let i = 0; i < 50 && (await shown()).length < 2; i++) await sleep(100);
    assert.match((await shown())[1].body, /Visa for Japan/);
    await shot(prefs, "desktop-settings-top", "main");
  });

  test("Quick Access lists what fits the app or website in front first, then what was used last", async () => {
    const qa = await windowMatching(app, (u) => u.endsWith("/renderer/quick-access.html"));
    const first = async (front: object | null) => {
      await hook(app, "setTestFront", front);
      await hook(app, "hideQuickAccess");
      await hook(app, "showQuickAccess");
      await qa.waitForTimeout(700);
      const li = qa.locator("#list li").first();
      return [(await li.locator(".title").textContent())!, await qa.locator(".suggested").count()] as const;
    };
    await qa.keyboard.press("ArrowDown").catch(() => {});
    assert.deepEqual(await first({ name: "Google Chrome", url: "https://login.gitforge.test/x?y" }), ["GitforgeSuggested", 1]);
    assert.match((await qa.locator("#list li.sel").textContent())!, /^GGitforge|^Gitforge/, "Return acts on the suggestion");
    if (SHOTS) await qa.screenshot({ path: path.join(SHOTS, "quick-access-suggested.png") });
    assert.deepEqual(await first({ name: "Acme" }), ["Acme CorpSuggested", 1]);
    assert.equal((await first({ name: "Google Chrome", url: "https://notgitforge.test.evil.example" }))[1], 0);
    await main.evaluate(() => void (location.hash = "#/AllItems"));
    await main.locator("[data-item-row]", { hasText: "Travel Visa" }).click();
    await sleep(1200);
    assert.deepEqual(await first({}), ["Travel Visa", 0]);
    await hook(app, "hideQuickAccess");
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
