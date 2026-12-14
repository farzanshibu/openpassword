import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { createPublicKey, verify } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { after, test } from "node:test";
import { generateEd25519 } from "@openpassword/core";
import { AGENT, SshReader, agentSign, blobFromPublicKeyLine, describeSignData, fingerprint, frame, identitiesAnswer, parsePrivateKey, parseSignRequest, publicKeyLine, sshString, takeMessages, u32 } from "./ssh-keys.ts";

/** Verifies an agent signature with Node's crypto (independently of the signing code path). */
function verifies(type: string, blob: Buffer, data: Buffer, sig: Buffer, key: ReturnType<typeof parsePrivateKey>["key"]): boolean {
  const r = new SshReader(sig);
  const alg = r.str();
  const raw = r.bytes();
  const pub = createPublicKey(key);
  if (type === "ssh-ed25519") return alg === "ssh-ed25519" && verify(null, data, pub, raw);
  if (type === "ssh-rsa") return verify(alg === "rsa-sha2-512" ? "sha512" : alg === "rsa-sha2-256" ? "sha256" : "sha1", data, pub, raw);
  const size = { "ecdsa-sha2-nistp256": 32, "ecdsa-sha2-nistp384": 48, "ecdsa-sha2-nistp521": 66 }[type]!;
  const hash = { "ecdsa-sha2-nistp256": "sha256", "ecdsa-sha2-nistp384": "sha384", "ecdsa-sha2-nistp521": "sha512" }[type]!;
  const rs = new SshReader(raw);
  const fix = (b: Buffer) => Buffer.concat([Buffer.alloc(Math.max(0, size - b.length)), b.subarray(Math.max(0, b.length - size))]);
  const p1363 = Buffer.concat([fix(rs.bytes()), fix(rs.bytes())]);
  void blob;
  return verify(hash, data, { key: pub, dsaEncoding: "ieee-p1363" }, p1363);
}

test("Ed25519 keys made by @openpassword/core (as the web app saves them)", async () => {
  const { privateKey, info } = await generateEd25519("me@laptop");
  const k = parsePrivateKey(privateKey);
  assert.equal(k.type, "ssh-ed25519");
  assert.equal(k.comment, "me@laptop");
  assert.equal(publicKeyLine(k.publicBlob, k.comment), info.publicKey + "") ;
  assert.equal(fingerprint(k.publicBlob), info.fingerprint);
  const data = Buffer.from("session data");
  assert.ok(verifies(k.type, k.publicBlob, data, agentSign(k, data, 0), k.key));
});

const dirs: string[] = [];
const tmp = () => {
  const d = mkdtempSync(path.join(os.tmpdir(), "opw-sshkey-"));
  dirs.push(d);
  return d;
};
after(() => dirs.forEach((d) => rmSync(d, { recursive: true, force: true })));

const hasKeygen = (() => {
  try {
    execFileSync("ssh-keygen", ["-?"], { stdio: "ignore" });
    return true;
  } catch (e) {
    return (e as { status?: number }).status !== undefined && (e as { status?: number }).status !== 127;
  }
})();

for (const [t, args] of [
  ["ssh-ed25519", ["-t", "ed25519"]],
  ["ssh-rsa", ["-t", "rsa", "-b", "2048"]],
  ["ecdsa-sha2-nistp256", ["-t", "ecdsa", "-b", "256"]],
  ["ecdsa-sha2-nistp384", ["-t", "ecdsa", "-b", "384"]],
  ["ecdsa-sha2-nistp521", ["-t", "ecdsa", "-b", "521"]],
] as const) {
  test(`${t} keys from ssh-keygen: public key and signatures`, { skip: !hasKeygen && "ssh-keygen not installed" }, () => {
    const dir = tmp();
    const file = path.join(dir, "k");
    execFileSync("ssh-keygen", [...args, "-N", "", "-C", "test key", "-f", file, "-q"]);
    const k = parsePrivateKey(readFileSync(file, "utf8"));
    assert.equal(k.type, t);
    assert.equal(publicKeyLine(k.publicBlob, k.comment), readFileSync(`${file}.pub`, "utf8").trim());
    assert.deepEqual(blobFromPublicKeyLine(readFileSync(`${file}.pub`, "utf8")), k.publicBlob);
    const data = Buffer.from("data to sign");
    for (const flags of t === "ssh-rsa" ? [0, 2, 4] : [0]) assert.ok(verifies(t, k.publicBlob, data, agentSign(k, data, flags), k.key), `flags ${flags}`);
    if (t === "ssh-rsa") assert.equal(new SshReader(agentSign(k, data, 4)).str(), "rsa-sha2-512");
  });
}

test("passphrase-protected keys are refused with a clear message", { skip: !hasKeygen && "ssh-keygen not installed" }, () => {
  const dir = tmp();
  execFileSync("ssh-keygen", ["-t", "ed25519", "-N", "secret", "-f", path.join(dir, "k"), "-q"]);
  assert.throws(() => parsePrivateKey(readFileSync(path.join(dir, "k"), "utf8")), /passphrase/);
});

test("agent framing", () => {
  const a = frame(AGENT.REQUEST_IDENTITIES);
  const sign = frame(AGENT.SIGN_REQUEST, Buffer.concat([sshString(Buffer.from("blob")), sshString(Buffer.from("data")), u32(4)]));
  const { messages, rest } = takeMessages(Buffer.concat([a, sign, sign.subarray(0, 3)]));
  assert.equal(messages.length, 2);
  assert.equal(messages[0].type, AGENT.REQUEST_IDENTITIES);
  assert.deepEqual(parseSignRequest(messages[1].body), { blob: Buffer.from("blob"), data: Buffer.from("data"), flags: 4 });
  assert.equal(rest.length, 3);
  assert.throws(() => takeMessages(u32(10_000_000)));
  const ans = identitiesAnswer([{ blob: Buffer.from("k1"), comment: "one" }]);
  const r = new SshReader(ans.subarray(5));
  assert.equal(ans[4], AGENT.IDENTITIES_ANSWER);
  assert.equal(r.u32(), 1);
  assert.equal(r.str(), "k1");
  assert.equal(r.str(), "one");
});

test("describes what a signature is for", () => {
  assert.equal(describeSignData(Buffer.concat([Buffer.from("SSHSIG"), sshString("git")])), "sign a Git commit or tag");
  const auth = Buffer.concat([sshString(Buffer.alloc(32)), Buffer.from([50]), sshString("git"), sshString("ssh-connection"), sshString("publickey")]);
  assert.equal(describeSignData(auth), "sign in to an SSH server as “git”");
});
