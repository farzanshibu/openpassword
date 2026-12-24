import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { generateKeyPairSync } from "node:crypto";
import { chmodSync, mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { test } from "node:test";
import { readOwnFile, scanSshFolder } from "./ssh-disk.ts";

const unix = process.platform !== "win32";

test("finds private keys and what's wrong with them; reads nothing else", { skip: !unix || !!spawnSync("ssh-keygen", ["-?"]).error }, async () => {
  const top = mkdtempSync(path.join(os.tmpdir(), "opw-disk-"));
  const dir = path.join(top, ".ssh");
  try {
    mkdirSync(path.join(dir, "work", "a", "b"), { recursive: true });
    const gen = (name: string, ...args: string[]) => execFileSync("ssh-keygen", ["-q", "-f", path.join(dir, name), "-C", `me@${name}`, ...args]);
    gen("id_ed25519", "-t", "ed25519", "-N", "");
    gen("work/id_rsa", "-t", "rsa", "-b", "2048", "-N", "secret phrase");
    const rsa = generateKeyPairSync("rsa", { modulusLength: 1024 }).privateKey;
    writeFileSync(path.join(dir, "old.pem"), rsa.export({ type: "pkcs1", format: "pem" }), { mode: 0o644 });
    const ec = generateKeyPairSync("ec", { namedCurve: "P-256" }).privateKey;
    writeFileSync(path.join(dir, "enc.pem"), ec.export({ type: "pkcs8", format: "pem", cipher: "aes-256-cbc", passphrase: "x" }), { mode: 0o600 });
    // things that must not be read
    const outside = path.join(top, "outside");
    execFileSync("ssh-keygen", ["-q", "-t", "ed25519", "-N", "", "-f", outside]);
    symlinkSync(outside, path.join(dir, "link"));
    symlinkSync(top, path.join(dir, "linkdir"));
    symlinkSync(outside, path.join(dir, "enc.pem.pub")); // not even for the public half
    execFileSync("mkfifo", [path.join(dir, "pipe")]);
    writeFileSync(path.join(dir, "huge"), `-----BEGIN OPENSSH PRIVATE KEY-----\n${"A".repeat(70_000)}`);
    writeFileSync(path.join(dir, "known_hosts"), "github.com ssh-ed25519 AAAA");
    writeFileSync(path.join(dir, "notes"), "hello");
    writeFileSync(path.join(dir, "work", "a", "b", "deep"), rsa.export({ type: "pkcs1", format: "pem" }));

    const scan = await scanSshFolder(dir);
    assert.deepEqual(scan.keys.map((k) => k.name), ["enc.pem", "id_ed25519", "old.pem", "work/id_rsa"]);
    assert.deepEqual(scan.links.sort(), ["enc.pem.pub", "link", "linkdir"]);
    const by = Object.fromEntries(scan.keys.map((k) => [k.name, k]));
    assert.deepEqual([by.id_ed25519.keyType, by.id_ed25519.encrypted, by.id_ed25519.weak, by.id_ed25519.loose, by.id_ed25519.comment], ["Ed25519", false, null, false, "me@id_ed25519"]);
    assert.match(by.id_ed25519.fingerprint!, /^SHA256:/);
    assert.deepEqual([by["old.pem"].keyType, by["old.pem"].encrypted, by["old.pem"].weak, by["old.pem"].loose], ["RSA 1024-bit", false, "weak", true]);
    assert.deepEqual([by["work/id_rsa"].keyType, by["work/id_rsa"].encrypted, by["work/id_rsa"].weak], ["RSA 2048-bit", true, "short"]);
    assert.deepEqual([by["enc.pem"].encrypted, by["enc.pem"].fingerprint], [true, null]);
    assert.ok(!JSON.stringify(scan).includes("PRIVATE KEY"), "no key text in the result");

    // someone else's files
    assert.equal(readOwnFile(path.join(dir, "notes"), 12345), null);
    assert.deepEqual((await scanSshFolder(dir, 12345)).exists, false);
    chmodSync(path.join(dir, "id_ed25519"), 0o000);
    assert.equal((await scanSshFolder(dir)).keys.some((k) => k.name === "id_ed25519"), process.getuid?.() === 0);

    // the folder itself may be a link
    symlinkSync(dir, path.join(top, "dotfiles"));
    assert.equal((await scanSshFolder(path.join(top, "dotfiles"))).exists, true);
    assert.deepEqual(await scanSshFolder(path.join(top, "none")), { folder: path.join(top, "none"), exists: false, keys: [], links: [], truncated: false });
  } finally {
    rmSync(top, { recursive: true, force: true });
  }
});
