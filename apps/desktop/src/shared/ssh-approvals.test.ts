import assert from "node:assert/strict";
import { test } from "node:test";
import { ApprovalMemory, originOfConnection, parseSessionBind, saysForwarding, type ApprovalClient } from "./ssh-approvals.ts";
import { sshString } from "./ssh-keys.ts";

const client = (id: string, origin: ApprovalClient["origin"] = "local"): ApprovalClient => ({ id, origin });
const git = client("ssh-keygen|Terminal");
const code = client("ssh-keygen|Visual Studio Code");

test("once per app: an approval covers that app and that key", () => {
  const m = new ApprovalMemory();
  assert.equal(m.scope(git), "app");
  m.remember(git, "k1");
  assert.ok(m.covers(git, "k1"));
  assert.ok(!m.covers(git, "k2"));
  assert.ok(!m.covers(code, "k1"));
});

test("once for all apps: every local app, only for the key that was approved", () => {
  const m = new ApprovalMemory();
  m.configure("app", true);
  assert.equal(m.scope(git), "all");
  m.remember(git, "k1");
  assert.ok(m.covers(code, "k1"));
  assert.ok(!m.covers(code, "k2"));
  m.clear();
  assert.ok(!m.covers(git, "k1"));
});

test("forwarded and unnamed clients gain nothing from an approval for all apps, and give none", () => {
  const m = new ApprovalMemory();
  m.configure("app", true);
  m.remember(git, "k1");
  for (const origin of ["forwarded", "unsure"] as const) {
    const ssh = client(`ssh|Terminal ${origin}`, origin);
    assert.equal(m.scope(ssh), "app");
    assert.ok(!m.covers(ssh, "k1"), origin);
    m.remember(ssh, "k2");
    assert.ok(m.covers(ssh, "k2"), "as with once per app");
    assert.ok(!m.covers(git, "k2"), "approving a forwarded request says nothing about other apps");
  }
  const unknown = client("unknown");
  assert.equal(m.scope(unknown), "once");
  m.remember(unknown, "k1");
  assert.ok(!m.covers(unknown, "k1"));
});

test("time limits, and changing the choice forgets approvals", () => {
  const m = new ApprovalMemory();
  m.configure("4h", true);
  m.remember(git, "k1", 1000, 100);
  assert.ok(m.covers(code, "k1", 1399));
  assert.ok(!m.covers(code, "k1", 1400));
  m.configure("app", true);
  m.remember(git, "k1");
  m.configure("app", true);
  assert.ok(m.covers(git, "k1"), "nothing changed");
  m.configure("app", false);
  assert.ok(!m.covers(git, "k1"));
  m.configure("always", true);
  assert.equal(m.scope(git), "once");
  m.remember(git, "k1");
  assert.ok(!m.covers(git, "k1"));
});

test("session-bind messages", () => {
  const bind = (flag: number, name = "session-bind@openssh.com") => Buffer.concat([...[name, "hostkey", "session", "sig"].map((s) => sshString(Buffer.from(s))), Buffer.from([flag])]);
  assert.deepEqual(parseSessionBind(bind(1)), { forwarding: true });
  assert.deepEqual(parseSessionBind(bind(0)), { forwarding: false });
  assert.equal(parseSessionBind(bind(1, "query")), null);
  assert.equal(parseSessionBind(bind(1).subarray(0, 40)), null);
});

test("where requests come from", () => {
  const [own, fwd] = [{ forwarding: false }, { forwarding: true }];
  assert.equal(originOfConnection("ssh", [own], true), "local");
  assert.equal(originOfConnection("ssh", [fwd, own], true), "forwarded", "the server's own ssh can't take the mark back");
  assert.equal(originOfConnection("ssh", [], true), "unsure");
  assert.equal(originOfConnection("ssh", [own], false), "unsure", "an old ssh passes on the other end's messages unmarked");
  assert.equal(originOfConnection("ssh", [own], null), "unsure");
  assert.equal(originOfConnection("ssh-keygen", [], null), "local");
  assert.equal(originOfConnection("Tower", [], null), "local");
  for (const relay of ["socat", "com.docker.backend", "plink.exe", "limactl", "sshd-session"]) assert.equal(originOfConnection(relay, [], null), "unsure", relay);
  assert.equal(saysForwarding("OpenSSH_10.3p1, LibreSSL 3.3.6"), true);
  assert.equal(saysForwarding("OpenSSH_8.9p1"), true);
  assert.equal(saysForwarding("OpenSSH_8.1p1"), false);
  assert.equal(saysForwarding("Dropbear"), null);
});
