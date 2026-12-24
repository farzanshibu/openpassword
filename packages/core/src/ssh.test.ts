import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { generateKeyPairSync, createPrivateKey, createPublicKey } from "node:crypto";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { test } from "node:test";
import { convertSshKey, formatSshAddress, inspectSshKey, normalizeSshAddress, parseSshAddress } from "./ssh.ts";

const pem = (k: ReturnType<typeof createPrivateKey>, type: "pkcs8" | "pkcs1" | "sec1", passphrase?: string) =>
  String(k.export({ type, format: "pem", ...(passphrase ? { cipher: "aes-256-cbc", passphrase } : {}) } as never));
const KEYS = {
  ed25519: generateKeyPairSync("ed25519").privateKey,
  rsa: generateKeyPairSync("rsa", { modulusLength: 2048 }).privateKey,
  p256: generateKeyPairSync("ec", { namedCurve: "P-256" }).privateKey,
  p384: generateKeyPairSync("ec", { namedCurve: "P-384" }).privateKey,
  p521: generateKeyPairSync("ec", { namedCurve: "P-521" }).privateKey,
};
const TYPES = { ed25519: "Ed25519", rsa: "RSA 2048-bit", p256: "ECDSA P-256", p384: "ECDSA P-384", p521: "ECDSA P-521" };

test("PKCS#8 ↔ OpenSSH: the same key, and the same text every time", async () => {
  for (const [name, key] of Object.entries(KEYS)) {
    const pkcs8 = pem(key, "pkcs8");
    const openssh = await convertSshKey(pkcs8, "openssh");
    assert.match(openssh, /^-----BEGIN OPENSSH PRIVATE KEY-----\n/, name);
    assert.equal(await convertSshKey(pkcs8, "openssh"), openssh, `${name}: deterministic`);
    assert.equal(await convertSshKey(openssh, "openssh"), openssh, `${name}: already in that format`);
    assert.equal(await convertSshKey(openssh, "pkcs8"), pkcs8, `${name}: back to what OpenSSL writes`);
    const [a, b] = [await inspectSshKey(pkcs8), await inspectSshKey(openssh)];
    assert.deepEqual(a, b);
    assert.equal(a!.keyType, TYPES[name as keyof typeof TYPES]);
    assert.equal(a!.encrypted, false);
  }
});

test("PKCS#1 and SEC1 PEM are read too", async () => {
  assert.equal(await convertSshKey(pem(KEYS.rsa, "pkcs1"), "pkcs8"), pem(KEYS.rsa, "pkcs8"));
  assert.equal(await convertSshKey(pem(KEYS.p256, "sec1"), "pkcs8"), pem(KEYS.p256, "pkcs8"));
  assert.equal((await inspectSshKey(pem(KEYS.rsa, "pkcs1")))!.publicKey, (await inspectSshKey(pem(KEYS.rsa, "pkcs8")))!.publicKey);
});

test("keys with a passphrase and other text can't be converted", async () => {
  const enc = pem(KEYS.ed25519, "pkcs8", "secret");
  assert.deepEqual(await inspectSshKey(enc), { keyType: "PKCS#8", publicKey: "", fingerprint: "", encrypted: true });
  assert.equal((await inspectSshKey(pem(KEYS.rsa, "pkcs1", "secret")))!.encrypted, true);
  await assert.rejects(convertSshKey(enc, "openssh"), /passphrase/);
  await assert.rejects(convertSshKey("hello", "openssh"), /isn't an SSH key/);
  await assert.rejects(convertSshKey("-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----", "openssh"), /isn't an SSH key/);
  assert.equal(await inspectSshKey("hello"), null);
  assert.equal(await inspectSshKey("-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n-----END OPENSSH PRIVATE KEY-----"), null);
});

test("OpenSSH reads what's converted, and its keys convert back", { skip: spawnSync("ssh-keygen", ["-?"]).error ? "needs ssh-keygen" : false }, async () => {
  const dir = mkdtempSync(path.join(os.tmpdir(), "opw-ssh-"));
  try {
    for (const [name, key] of Object.entries(KEYS)) {
      const file = path.join(dir, name);
      const text = await convertSshKey(pem(key, "pkcs8"), "openssh");
      writeFileSync(file, text, { mode: 0o600 });
      assert.equal(execFileSync("ssh-keygen", ["-y", "-f", file], { encoding: "utf8" }).trim(), (await inspectSshKey(text))!.publicKey, name);
    }
    const file = path.join(dir, "enc");
    execFileSync("ssh-keygen", ["-q", "-t", "ed25519", "-N", "pass phrase", "-C", "", "-f", file]);
    const { readFileSync } = await import("node:fs");
    const info = (await inspectSshKey(readFileSync(file, "utf8")))!;
    assert.equal(info.encrypted, true);
    assert.equal(info.publicKey, readFileSync(`${file}.pub`, "utf8").trim());
    for (const [i, type] of [["1", "rsa"], ["2", "ecdsa"], ["3", "ed25519"]]) {
      const f = path.join(dir, i);
      execFileSync("ssh-keygen", ["-q", "-t", type, "-N", "", "-C", "me@host", "-f", f]);
      const text = readFileSync(f, "utf8");
      const converted = await convertSshKey(text, "pkcs8");
      assert.ok(createPublicKey(createPrivateKey(converted)));
      assert.equal((await inspectSshKey(converted))!.fingerprint, (await inspectSshKey(text))!.fingerprint);
    }
  } finally {
    rmSync(dir, { recursive: true });
  }
});

test("server addresses: ordinary ones only", () => {
  assert.deepEqual(parseSshAddress("ssh://git@github.com"), { user: "git", host: "github.com", port: null });
  assert.deepEqual(parseSshAddress("SSH://db-1.internal:2222/"), { user: null, host: "db-1.internal", port: 2222 });
  assert.deepEqual(parseSshAddress("ssh://root@[2001:db8::1]:22"), { user: "root", host: "2001:db8::1", port: 22 });
  assert.equal(formatSshAddress(parseSshAddress("ssh://root@[2001:db8::1]:22")!), "ssh://root@[2001:db8::1]:22");
  assert.equal(normalizeSshAddress(" git@github.com "), "ssh://git@github.com");
  assert.equal(normalizeSshAddress("host:2222"), "ssh://host:2222");
  assert.equal(normalizeSshAddress("https://github.com"), "https://github.com");
  for (const bad of [
    "ssh://-oProxyCommand=touch%20x", "ssh://-oProxyCommand=x@host", "ssh://user@-host", "ssh://-", "ssh://", "ssh://@host", "ssh://user:pw@host", "ssh://host/path", "ssh://host?x", "ssh://host#x",
    "ssh://a b@host", "ssh://host name", "ssh://host\nProxyCommand x", "ssh://us\ner@host", "ssh://host;rm", "ssh://$(id)", "ssh://`id`", "ssh://host%h", "ssh://%u@host", "ssh://*", "ssh://git*hub.com", "ssh://!host", "ssh://host,other",
    "ssh://host:0", "ssh://host:65536", "ssh://host:22x", "ssh://[::1", "ssh://[::1%lo0]", "ssh://[github.com]", "ssh://.host", "ssh://host..name", "ssh://a\u0000b", "ssh://\u202ehost", "ssh://ho\"st", "ssh://a@b@c", `ssh://${"a".repeat(64)}`, `ssh://${"a.".repeat(140)}a`,
    "https://host", "javascript:alert(1)", "",
  ])
    assert.equal(parseSshAddress(bad), null, JSON.stringify(bad));
});
