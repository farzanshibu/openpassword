import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { test } from "node:test";
import { parseSshAddress, type SshAddress } from "@openpassword/core/ssh";
import { buildSshConfig, configHosts, customTerminal, defaultTerminal, hasInclude, includeLine, parseTerminalCommand, sanitizeHosts, sshArguments, withInclude } from "./ssh-hosts.ts";

const PUB = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJ8o7xk0mYVw3vV0Jm8qXoQ6v0m1Yk8b8b3bqf0u3z5r";
const at = (s: string) => parseSshAddress(s)!;
const entry = (address: string, more: object = {}) => ({ itemId: "i1", title: "Key", vault: "V", address, publicKey: PUB, shared: false, ...more });
const HOSTILE = [
  "ssh://-oProxyCommand=touch$IFS/tmp/x", "ssh://a@-oProxyCommand=x", "ssh://-lroot@host", "ssh://host;touch /tmp/x", "ssh://$(touch x)", "ssh://`x`", "ssh://host\n  ProxyCommand touch /tmp/x",
  "ssh://git\r\nHost *@host", "ssh://*", "ssh://h?st", "ssh://!host", "ssh://a,b", "ssh://%h", "ssh://ho st", 'ssh://"host"', "ssh://'host'", "ssh://host\\x", "ssh://host\u0000", "ssh://~root", "ssh://host:99999", "file:///etc/passwd",
];

test("hosts from the vault page: hostile addresses are dropped, text is cleaned", () => {
  assert.deepEqual(sanitizeHosts(HOSTILE.map((h) => entry(h))), []);
  assert.deepEqual(sanitizeHosts(null), []);
  assert.deepEqual(sanitizeHosts([null, 3, { address: 1 }, entry("ssh://ok", { itemId: 7 })]), []);
  const [h] = sanitizeHosts([entry("ssh://git@github.com", { title: "a\u202eb\nc", publicKey: `${PUB} comment\nProxyCommand x`, shared: undefined })]);
  assert.equal(h.title, "a b c");
  assert.equal(h.publicKey, PUB, "nothing after the key itself");
  assert.equal(h.shared, true, "shared unless the page says it isn't");
  assert.equal(sanitizeHosts([entry("ssh://x", { publicKey: "ssh-ed25519 nonsense" })])[0].publicKey, null);
});

test("allowing a shared server means that address with that key", () => {
  const ids = (h: object) => sanitizeHosts([h])[0].id;
  const base = entry("ssh://git@github.com", { shared: true });
  const id = ids(base);
  assert.notEqual(ids({ ...base, address: "ssh://git@evil.example" }), id);
  assert.notEqual(ids({ ...base, address: "ssh://other@github.com" }), id);
  assert.notEqual(ids({ ...base, publicKey: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" }), id);
  const hosts = sanitizeHosts([base, entry("ssh://mine.example"), entry("ssh://nokey.example", { publicKey: undefined })]);
  assert.deepEqual(configHosts(hosts, []).map((h) => h.address.host), ["mine.example"]);
  assert.deepEqual(configHosts(hosts, [id]).map((h) => h.address.host), ["github.com", "mine.example"]);
});

const CONFIG = [
  { address: at("ssh://git@github.com"), identityFile: "~/.openpassword/keys/a.pub" },
  { address: at("ssh://deploy@build.example:2222"), identityFile: "~/.openpassword/keys/b.pub" },
  { address: at("ssh://ops@build.example:2222"), identityFile: "~/.openpassword/keys/c.pub" },
];

test("the configuration file", () => {
  const text = buildSshConfig(CONFIG, "~/.openpassword/agent.sock");
  assert.match(text, /^# Written by OpenPassword/);
  assert.ok(text.includes("\nHost github.com\n  User git\n  IdentityAgent ~/.openpassword/agent.sock\n  IdentityFile ~/.openpassword/keys/a.pub\n  IdentitiesOnly yes\n"), text);
  assert.ok(text.includes("\nMatch originalhost build.example user deploy\n  Port 2222\n"), text);
  assert.ok(text.includes("\nMatch originalhost build.example user ops\n  Port 2222\n"), text);
  assert.match(buildSshConfig([{ ...CONFIG[0], identityFile: "/Users/a b/50%/k.pub" }], null), /IdentityFile "\/Users\/a b\/50%%\/k\.pub"/);
  // never anything that wasn't checked
  for (const host of ["*", "-x", "a\nProxyCommand x"]) assert.throws(() => buildSshConfig([{ address: { user: null, host, port: null }, identityFile: "k" }], null));
  assert.throws(() => buildSshConfig([{ ...CONFIG[0], identityFile: 'k"\nProxyCommand x' }], null));
});

test("ssh reads it: each server gets its own key only", { skip: spawnSync("ssh", ["-V"]).error ? "needs ssh" : false }, () => {
  const dir = mkdtempSync(path.join(os.tmpdir(), "opw-sshcfg-"));
  try {
    const inc = path.join(dir, "ssh config");
    writeFileSync(inc, buildSshConfig(CONFIG, "/tmp/agent.sock"));
    const main = path.join(dir, "config");
    writeFileSync(main, withInclude("Host *\n  User fallback\n  IdentityFile ~/.ssh/other\n", inc), { mode: 0o600 });
    const g = (...args: string[]) => execFileSync("ssh", ["-F", main, "-G", ...args], { encoding: "utf8" });
    const gh = g("github.com");
    assert.match(gh, /^user git$/m);
    assert.match(gh, /^identitiesonly yes$/m);
    assert.match(gh, /^identityagent \/tmp\/agent\.sock$/m);
    assert.match(gh, /^identityfile ~\/\.openpassword\/keys\/a\.pub$/m);
    assert.match(g("ops@build.example"), /^identityfile ~\/\.openpassword\/keys\/c\.pub$/m);
    assert.doesNotMatch(g("ops@build.example"), /keys\/b\.pub/);
    assert.match(g("-l", "deploy", "build.example"), /^port 2222$/m);
    // the included blocks don't swallow what follows in the person's own file
    const other = g("other.example");
    assert.match(other, /^user fallback$/m);
    assert.match(other, /^identitiesonly no$/m);
  } finally {
    rmSync(dir, { recursive: true });
  }
});

test("the Include line", () => {
  const f = "~/.openpassword/ssh-config";
  assert.equal(includeLine(f), "Include ~/.openpassword/ssh-config");
  const next = withInclude("Host a\n", f);
  assert.ok(next.endsWith("\n\nHost a\n"));
  assert.ok(hasInclude(next, [f]));
  assert.ok(hasInclude('  include = "/home/me/.openpassword/ssh-config" other', [f, "/home/me/.openpassword/ssh-config"]));
  assert.ok(!hasInclude("# Include ~/.openpassword/ssh-config\nInclude other\n", [f]));
});

test("ssh's arguments: separate, and never an option out of an address", () => {
  assert.deepEqual(sshArguments(at("ssh://git@github.com:22")), ["-p", "22", "-l", "git", "--", "github.com"]);
  assert.deepEqual(sshArguments(at("ssh://[::1]"), { publicKeyFile: "/k.pub", socket: "/a b/s" }), ['-oIdentityAgent="/a b/s"', "-oIdentitiesOnly=yes", "-i", "/k.pub", "--", "::1"]);
  for (const a of [{ user: "-x", host: "h", port: null }, { user: null, host: "-oProxyCommand=x", port: null }, { user: null, host: "h", port: 0 }] as SshAddress[]) {
    assert.throws(() => sshArguments(a));
    assert.throws(() => defaultTerminal("darwin", "default", a, [], () => true));
  }
});

test("the person's terminal command is words, not shell text", () => {
  const ssh = ["ssh", "--", "h"];
  assert.deepEqual(customTerminal("wezterm start -- {ssh}", ssh), { command: "wezterm", args: ["start", "--", "ssh", "--", "h"] });
  assert.deepEqual(customTerminal('"/Apps/My Term" --title "a b" -e', ssh), { command: "/Apps/My Term", args: ["--title", "a b", "-e", "ssh", "--", "h"] });
  assert.deepEqual(customTerminal("term $(id) ; `x` && y", ssh).args.slice(0, 5), ["$(id)", ";", "`x`", "&&", "y"], "passed on as they are, nothing runs");
  for (const bad of ["", "  ", '"open', "sh -c '{ssh} x'", "sh -c x{ssh}", "{ssh}", "-e x", "a\nb", "t {ssh} {ssh}"]) assert.throws(() => parseTerminalCommand(bad), Error, bad);
});

test("default terminals", () => {
  const a = at("ssh://git@github.com:2222");
  const ssh = ["ssh", ...sshArguments(a)];
  assert.deepEqual(defaultTerminal("darwin", "iterm", a, ssh, () => false), { command: "/usr/bin/open", args: ["-b", "com.googlecode.iterm2", "ssh://git@github.com:2222"] });
  assert.deepEqual(defaultTerminal("linux", "default", a, ssh, (c) => c === "konsole"), { command: "konsole", args: ["-e", ...ssh] });
  assert.equal(defaultTerminal("linux", "default", a, ssh, () => false), null);
  assert.equal(defaultTerminal("win32", "default", a, ["ssh.exe"], () => false)!.command, "ssh.exe");
});
