import assert from "node:assert/strict";
import { test } from "node:test";
import {
  createKeyset,
  decryptJSON,
  deriveKeys,
  encryptJSON,
  generateAesKey,
  generateSecretKey,
  isValidSecretKey,
  newSalt,
  unlockKeyset,
  unwrapVaultKey,
  wrapVaultKey,
} from "./crypto.ts";
import { toBase32, utf8 } from "./encoding.ts";
import { generatePassword, DEFAULT_GENERATOR } from "./generator.ts";
import { buildOtpUri, parseOtp, totp } from "./totp.ts";
import { exportCsv, importCsv, parseCsv } from "./csv.ts";
import { generateEd25519, inspectSshKey } from "./ssh.ts";
import { buildTagTree, getPassword, matchesQuery, newItem, passwordHistory, withHistory } from "./items.ts";
import { analyzeWatchtower } from "./watchtower.ts";
import { estimateBits, strengthFromBits } from "./strength.ts";

test("secret key format", () => {
  const sk = generateSecretKey();
  assert.match(sk, /^K2-[2-9A-HJ-NP-Z]{6}-[2-9A-HJ-NP-Z]{6}(-[2-9A-HJ-NP-Z]{5}){4}$/);
  assert.ok(isValidSecretKey(sk));
  assert.ok(isValidSecretKey(sk.toLowerCase().replace(/-/g, " ")));
  assert.ok(!isValidSecretKey("K2-ABC"));
});

test("key derivation, keyset and vault key wrapping round-trip", async () => {
  const sk = generateSecretKey();
  const salt = newSalt();
  const a = await deriveKeys("correct horse", sk, "Me@Example.com", salt, 1000);
  const b = await deriveKeys("correct horse", sk, "me@example.com ", salt, 1000);
  assert.equal(a.authKey, b.authKey, "email is normalized");
  const wrong = await deriveKeys("correct horsf", sk, "me@example.com", salt, 1000);
  assert.notEqual(a.authKey, wrong.authKey);

  const { keyset } = await createKeyset(a.encKey);
  const unlocked = await unlockKeyset(b.encKey, keyset);
  await assert.rejects(unlockKeyset(wrong.encKey, keyset));

  const vaultKey = await generateAesKey();
  const wrapped = await wrapVaultKey(vaultKey, unlocked.publicKey);
  const vk2 = await unwrapVaultKey(wrapped, unlocked.privateKey);
  const blob = await encryptJSON(vaultKey, { hello: "world" }, "item-1");
  assert.deepEqual(await decryptJSON(vk2, blob, "item-1"), { hello: "world" });
  await assert.rejects(decryptJSON(vk2, blob, "item-2"), "AAD binds ciphertext to the item id");
});

test("TOTP matches RFC 6238 test vectors", async () => {
  const secret = toBase32(utf8("12345678901234567890"));
  const p = { secret, algorithm: "SHA-1" as const, digits: 8, period: 30 };
  assert.equal((await totp(p, 59_000)).code, "94287082");
  assert.equal((await totp(p, 1111111109_000)).code, "07081804");
  assert.equal((await totp(p, 20000000000_000)).code, "65353130");
  const parsed = parseOtp(`otpauth://totp/ACME:alice@acme.com?secret=${secret}&issuer=ACME&digits=8`);
  assert.equal(parsed?.issuer, "ACME");
  assert.equal(parsed?.account, "alice@acme.com");
  assert.equal(parsed?.digits, 8);
});

test("password generator", () => {
  const r = generatePassword({ ...DEFAULT_GENERATOR, length: 32 });
  assert.equal(r.length, 32);
  assert.match(r, /[0-9]/);
  assert.match(r, /[^A-Za-z0-9]/);
  const m = generatePassword({ ...DEFAULT_GENERATOR, mode: "memorable", words: 5, separator: "hyphen" });
  assert.equal(m.split("-").length, 5);
  const p = generatePassword({ ...DEFAULT_GENERATOR, mode: "pin", length: 6 });
  assert.match(p, /^\d{6}$/);
});

test("csv import/export round-trip", () => {
  assert.deepEqual(parseCsv('a,"b ""q"", c",d\r\n1,"multi\nline",3\n'), [
    ["a", 'b "q", c', "d"],
    ["1", "multi\nline", "3"],
  ]);
  const csv = "name,url,username,password,note\nGitHub,https://github.com,octo,hunter2,hi\n";
  const { items } = importCsv(csv, "v1");
  assert.equal(items.length, 1);
  assert.equal(items[0].title, "GitHub");
  assert.equal(getPassword(items[0]), "hunter2");
  const back = importCsv(exportCsv(items), "v1").items[0];
  assert.equal(back.websites[0].url, "https://github.com");
  assert.equal(getPassword(back), "hunter2");
});

test("ssh ed25519 generation and inspection", async () => {
  const { privateKey, info } = await generateEd25519("me@laptop");
  assert.match(privateKey, /^-----BEGIN OPENSSH PRIVATE KEY-----/);
  const parsed = await inspectSshKey(privateKey);
  assert.equal(parsed?.keyType, "Ed25519");
  assert.equal(parsed?.fingerprint, info.fingerprint);
  assert.ok(info.publicKey.startsWith(parsed!.publicKey));
});

test("history, tags, watchtower", () => {
  const a = newItem("LOGIN", "v");
  a.title = "A";
  a.sections[0].fields[1].value = "password1";
  a.websites[0].url = "http://github.com";
  a.tags = ["Work/Clients", "Starter Kit"];
  const a2 = withHistory(a, { ...a, sections: structuredClone(a.sections) });
  a2.sections[0].fields[1].value = "Str0ng-and-l0ng-passphrase!";
  assert.deepEqual(passwordHistory(a2).map((p) => p.value), ["password1"]);
  const b = newItem("LOGIN", "v");
  b.sections[0].fields[1].value = "password1";
  b.tags = ["Work"];
  const tree = buildTagTree([a, b]);
  assert.equal(tree.find((t) => t.name === "Work")?.count, 2);
  const report = analyzeWatchtower([a, b, { ...a, id: "c" }], { strengthOf: (pw) => strengthFromBits(estimateBits(pw)) });
  assert.ok(report.alerts.weak.length >= 2);
  assert.equal(report.alerts.reused.length, 3);
  assert.ok(report.alerts.unsecured.length >= 1);
  assert.ok(report.alerts.twoFactor.length >= 1);
});

test("SRP-6a: modPow matches Node's DH, handshake agrees, wrong key fails", async () => {
  const { SRP_N, modPow, bigToBytes, srpVerifier, srpClientProof, srpServerStart, srpServerVerify } = await import("./srp.ts");
  const nodeCrypto = await import("node:crypto");
  const dh = nodeCrypto.createDiffieHellman(Buffer.from(bigToBytes(SRP_N)), Buffer.from([5]));
  const priv = nodeCrypto.randomBytes(32);
  dh.setPrivateKey(priv);
  const expected = BigInt("0x" + dh.generateKeys("hex"));
  assert.equal(modPow(5n, BigInt("0x" + priv.toString("hex")), SRP_N), expected);

  const sk = generateSecretKey();
  const salt = newSalt();
  const { authKey } = await deriveKeys("hunter2 hunter2", sk, "a@b.co", salt, 1000);
  const v = srpVerifier(authKey);
  const hs = await srpServerStart(v);
  const client = await srpClientProof(authKey, hs.B);
  const server = await srpServerVerify(v, hs, client.A, client.M1);
  assert.ok(server);
  assert.equal(server!.M2, client.M2);
  assert.equal(server!.K, client.K);
  const wrong = await deriveKeys("hunter3 hunter3", sk, "a@b.co", salt, 1000);
  const bad = await srpClientProof(wrong.authKey, hs.B);
  assert.equal(await srpServerVerify(v, hs, bad.A, bad.M1), null);
  assert.equal(await srpServerVerify(v, hs, "0", client.M1), null, "A = 0 is rejected");
});

test("shared keypairs (groups, recovery) wrap vault keys end to end", async () => {
  const { createSharedKeypair, openSharedPrivateKey } = await import("./crypto.ts");
  const salt = newSalt();
  const { encKey } = await deriveKeys("pw pw pw pw", generateSecretKey(), "x@y.co", salt, 1000);
  const { unlocked: member } = await createKeyset(encKey);
  const group = await createSharedKeypair("group:g1");
  const wrappedHolder = await wrapVaultKey(group.holderKey, member.publicKey);
  const vaultKey = await generateAesKey();
  const wrappedVault = await wrapVaultKey(vaultKey, group.publicKey);
  // member side
  const holder = await unwrapVaultKey(wrappedHolder, member.privateKey);
  const gpk = await openSharedPrivateKey(holder, group.encPrivateKey, "group:g1");
  const vk = await unwrapVaultKey(wrappedVault, gpk);
  const blob = await encryptJSON(vaultKey, { ok: 1 });
  assert.deepEqual(await decryptJSON(vk, blob), { ok: 1 });
  await assert.rejects(openSharedPrivateKey(holder, group.encPrivateKey, "group:other"));
});

test("share links (format 2): id, retrieval token and key all come from the fragment secret", async () => {
  const { createShareSecret, deriveShareSecret, encryptJSON, decryptJSON, sha256 } = await import("./crypto.ts");
  const { fromB64, toHex } = await import("./encoding.ts");
  const s = await createShareSecret();
  assert.match(s.secret, /^[A-Za-z0-9_-]{43}$/);
  assert.match(s.id, /^[A-Za-z0-9_-]{22}$/);
  assert.match(s.token, /^[A-Za-z0-9_-]{43}$/);
  assert.match(s.tokenHash, /^[0-9a-f]{64}$/);
  // the server only stores sha256(token)
  assert.equal(toHex(await sha256(fromB64(s.token))), s.tokenHash);
  // deterministic: the recipient's browser derives the same id, token and key from the link
  const again = await deriveShareSecret(s.secret);
  assert.equal(again.id, s.id);
  assert.equal(again.token, s.token);
  const blob = await encryptJSON(s.key, { title: "x" }, `share:${s.id}`);
  assert.deepEqual(await decryptJSON(again.key, blob, `share:${s.id}`), { title: "x" });
  // independent values: neither the id nor the token is the key or the secret
  const other = await createShareSecret();
  assert.notEqual(other.id, s.id);
  assert.notEqual(s.token, s.secret);
  await assert.rejects(decryptJSON(other.key, blob, `share:${s.id}`));
  await assert.rejects(deriveShareSecret("c2hvcnQ"));
  // fixed vector, so every client (web, CLI, mobile) derives the same values
  const v = await deriveShareSecret("AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8");
  assert.equal(v.id, "FhrPqrrXs3hbXjaTYzUdGA");
  assert.equal(v.token, "txel6_Zv9fvx8eqoXOiMw0ZtGEfivqmV7JMffgYgC5A");
  assert.equal(v.tokenHash, "614ab11f97d6e7bce922a17c6bd482ebda417f2fd46300d051e71719f6bbd7a2");
});

test("attachments: the recorded SHA-256 must match what comes back", async () => {
  const { AttachmentIntegrityError, decryptFile, encryptFile, fileDigest, generateAesKey } = await import("./crypto.ts");
  const key = await generateAesKey();
  const data = new TextEncoder().encode("contract v2") as Uint8Array<ArrayBuffer>;
  const sha256 = await fileDigest(data);
  const enc = await encryptFile(key, data);
  assert.deepEqual(await decryptFile(key, enc, { sha256 }), data);
  // an older or different file under the same key, changed bytes, a truncated file, or a reference without a digest
  const older = await encryptFile(key, new TextEncoder().encode("contract v1") as Uint8Array<ArrayBuffer>);
  await assert.rejects(decryptFile(key, older, { sha256 }), AttachmentIntegrityError);
  const flipped = enc.slice();
  flipped[enc.length - 1] ^= 1;
  await assert.rejects(decryptFile(key, flipped, { sha256 }), AttachmentIntegrityError);
  await assert.rejects(decryptFile(key, enc.slice(0, 20), { sha256 }), AttachmentIntegrityError);
  await assert.rejects(decryptFile(key, enc, {}), AttachmentIntegrityError);
});

test("Steam Guard codes: steam://, Steam's own setup link and encoder=steam", async () => {
  const secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
  // RFC 6238 at 59 s gives the truncated value 1094287082 → five characters of Steam's alphabet
  let left = 1094287082;
  let want = "";
  for (let i = 0; i < 5; i++, left = Math.floor(left / 26)) want += "23456789BCDFGHJKMNPQRTVWXY"[left % 26];
  for (const uri of [`steam://${secret}`, `otpauth://totp/Steam:gabe?secret=${secret}&issuer=Steam`, `otpauth://totp/x?secret=${secret}&encoder=steam`]) {
    const p = parseOtp(uri)!;
    assert.equal(p.digits, 5, uri);
    assert.equal((await totp(p, 59_000)).code, want, uri);
    assert.equal((await totp(parseOtp(buildOtpUri(p))!, 59_000)).code, want);
  }
  assert.equal(parseOtp("steam://otpauth://totp/x"), null);
  assert.equal(parseOtp("steam://"), null);
  assert.equal(parseOtp(`otpauth://totp/Steamboat:x?secret=${secret}`)!.steam, undefined);
});

test("search: double quotes look up an exact phrase", () => {
  const item = { ...newItem("LOGIN", "v"), title: "Router at 10.1.2.3", notes: "blue door code" };
  assert.ok(matchesQuery(item, "code blue"));
  assert.ok(matchesQuery(item, '"10.1.2.3"'));
  assert.ok(matchesQuery(item, '"blue door" router'));
  assert.ok(!matchesQuery(item, '"door blue"'));
  assert.ok(matchesQuery(item, '"blue do'), "a quote still being typed");
});

test("search filters: =passkey, =favorite, =untagged, =tag:, =vault:, item ids", () => {
  const item = { ...newItem("LOGIN", "v1"), title: "GitHub", tags: ["Dev/Code"], favorite: true };
  item.sections[0].fields.push({ id: "o", type: "otp", label: "code", value: "JBSWY3DPEHPK3PXP" });
  const name = (id: string) => (id === "v1" ? "Team Alpha" : undefined);
  const m = (q: string) => matchesQuery(item, q, name);
  for (const q of ["=favorite", "=otp", "=tag:dev", "=tag:dev/code git", '=vault:"team alpha"', "=vault:team hub", "=vault:", item.id]) assert.ok(m(q), q);
  for (const q of ["=passkey", "=untagged", "=tag:de", "=vault:other", "=favorite nope", "=nosuchfilter", "=file"]) assert.ok(!m(q), q);
  assert.ok(matchesQuery({ ...item, notes: "a=b x" }, "a=b"), "an equals sign inside a word is text");
});
