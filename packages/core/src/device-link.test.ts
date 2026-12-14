import assert from "node:assert/strict";
import { test } from "node:test";
import { createKeyset, importAesKey, importPublicKey, randomBytes, unlockKeysetWithSymKey, unwrapRaw, wrapRaw, createSharedKeypair } from "./crypto.ts";
import { fromB64, toB64Url, utf8 } from "./encoding.ts";
import {
  LinkCodeMismatchError,
  LinkProtocolError,
  encodeToCurveP256,
  formatLinkCode,
  generateLinkCode,
  hashToCurveP256,
  hashToFieldP256,
  isValidLinkCode,
  jwkThumbprint,
  linkApproverFinish,
  linkApproverStart,
  linkDeviceOpen,
  linkDeviceRespond,
  type LinkContext,
} from "./device-link.ts";

const hx = (n: bigint) => n.toString(16).padStart(64, "0");

// RFC 9380 Appendix J.1.1 / J.1.2 (P256_XMD:SHA-256_SSWU_RO_ and _NU_)
test("hash-to-curve matches RFC 9380 test vectors", async () => {
  const ro = utf8("QUUX-V01-CS02-with-P256_XMD:SHA-256_SSWU_RO_");
  const [u0, u1] = await hashToFieldP256(utf8(""), ro, 2);
  assert.equal(hx(u0), "ad5342c66a6dd0ff080df1da0ea1c04b96e0330dd89406465eeba11582515009");
  assert.equal(hx(u1), "8c0f1d43204bd6f6ea70ae8013070a1518b43873bcd850aafa0a9e220e2eea5a");
  const p = await hashToCurveP256(utf8(""), ro);
  assert.equal(hx(p.x), "2c15230b26dbc6fc9a37051158c95b79656e17a1a920b11394ca91c44247d3e4");
  assert.equal(hx(p.y), "8a7a74985cc5c776cdfe4b1f19884970453912e9d31528c060be9ab5c43e8415");
  const abc = await hashToCurveP256(utf8("abc"), ro);
  assert.equal(hx(abc.x), "0bb8b87485551aa43ed54f009230450b492fead5f1cc91658775dac4a3388a0f");
  assert.equal(hx(abc.y), "5c41b3d0731a27a7b14bc0bf0ccded2d8751f83493404c84a88e71ffd424212e");
  const nu = await encodeToCurveP256(utf8(""), utf8("QUUX-V01-CS02-with-P256_XMD:SHA-256_SSWU_NU_"));
  assert.equal(hx(nu.x), "f871caad25ea3b59c16cf87c1894902f7e7b2c822c3d3f73596c5ace8ddd14d1");
  assert.equal(hx(nu.y), "87b9ae23335bee057b99bac1e68588b18b5691af476234b8971bc4f011ddc99b");
});

test("link codes: 6 characters, 30 bits, formatted ABC-DEF", () => {
  const seen = new Set<string>();
  for (let i = 0; i < 200; i++) {
    const c = generateLinkCode();
    assert.ok(isValidLinkCode(c));
    assert.match(formatLinkCode(c), /^[2-9A-HJ-NP-Z]{3}-[2-9A-HJ-NP-Z]{3}$/);
    seen.add(c);
  }
  assert.ok(seen.size > 195);
  assert.ok(isValidLinkCode("xbc-def"), "case and dashes don't matter");
  assert.equal(isValidLinkCode("ABC-DE0"), false, "0 isn't in the alphabet");
  assert.equal(isValidLinkCode("ABCDE"), false);
});

async function account() {
  const { keyset, unlocked } = await createKeyset(await importAesKey(randomBytes(32)));
  const symKey = new Uint8Array(await crypto.subtle.exportKey("raw", unlocked.symKey));
  return { keyset, symKey };
}

const ctx: LinkContext = { userId: "user1", deviceId: "dev1" };

test("honest link: the new device gets the account key and can open the keyset", async () => {
  const acct = await account();
  const a = await linkApproverStart(ctx);
  const b = await linkDeviceRespond(ctx, formatLinkCode(a.code).toLowerCase(), a.message);
  const fin = await linkApproverFinish(a.state, b.message, { symKey: acct.symKey, publicKey: acct.keyset.publicKey });
  const out = await linkDeviceOpen(b.state, fin);
  assert.deepEqual(out.symKey, acct.symKey);
  assert.equal(out.publicKeyThumbprint, await jwkThumbprint(acct.keyset.publicKey));
  await unlockKeysetWithSymKey(out.symKey, acct.keyset);
});

test("wrong code: the approver refuses and sends nothing", async () => {
  const acct = await account();
  const a = await linkApproverStart(ctx, "ABCDEF");
  const b = await linkDeviceRespond(ctx, "ABCDEG", a.message);
  await assert.rejects(linkApproverFinish(a.state, b.message, { symKey: acct.symKey, publicKey: acct.keyset.publicKey }), LinkCodeMismatchError);
});

test("devices, users and each round's nonce are bound into the session id", async () => {
  const acct = await account();
  for (const other of [{ ...ctx, deviceId: "dev2" }, { ...ctx, userId: "user2" }]) {
    const a = await linkApproverStart(ctx);
    const b = await linkDeviceRespond(other, a.code, a.message);
    await assert.rejects(linkApproverFinish(a.state, b.message, { symKey: acct.symKey, publicKey: acct.keyset.publicKey }), LinkCodeMismatchError);
  }
  // a changed nonce (part of the session id) breaks it too
  const a = await linkApproverStart(ctx);
  const b = await linkDeviceRespond(ctx, a.code, { ...a.message, nonce: toB64Url(randomBytes(16)) });
  await assert.rejects(linkApproverFinish(a.state, b.message, { symKey: acct.symKey, publicKey: acct.keyset.publicKey }), LinkCodeMismatchError);
});

test("malicious server: substituting its own key exchange is detected on both sides", async () => {
  const acct = await account();
  // The approver shows a code to the person; the server relays (and here, rewrites) the messages.
  const a = await linkApproverStart(ctx);

  // 1. The server answers the approver itself, guessing the code: the approver refuses (1 in 2^30 to get it right).
  const guess = generateLinkCode();
  const forged = await linkDeviceRespond(ctx, guess === a.code ? generateLinkCode() : guess, a.message);
  await assert.rejects(linkApproverFinish(a.state, forged.message, { symKey: acct.symKey, publicKey: acct.keyset.publicKey }), LinkCodeMismatchError);

  // 2. The server plays approver towards the new device with its own first message (it doesn't know the code):
  //    the device's reply is useless to it, and anything it "approves" with fails the device's check.
  const mitm = await linkApproverStart(ctx);
  const dev = await linkDeviceRespond(ctx, a.code, mitm.message);
  await assert.rejects(linkApproverFinish(mitm.state, dev.message, { symKey: randomBytes(32), publicKey: acct.keyset.publicKey }), LinkCodeMismatchError, "the server can't make the device's confirmation verify");
  const fake = await linkApproverStart(ctx, mitm.code);
  const fakeFinal = await linkApproverFinish(fake.state, (await linkDeviceRespond(ctx, mitm.code, fake.message)).message, { symKey: randomBytes(32), publicKey: acct.keyset.publicKey });
  await assert.rejects(linkDeviceOpen(dev.state, fakeFinal), LinkCodeMismatchError, "a fake approval doesn't open on the device");

  // 3. The server replays an honest final message from another round: refused.
  const honestA = await linkApproverStart(ctx);
  const honestB = await linkDeviceRespond(ctx, honestA.code, honestA.message);
  const honestFinal = await linkApproverFinish(honestA.state, honestB.message, { symKey: acct.symKey, publicKey: acct.keyset.publicKey });
  const laterA = await linkApproverStart(ctx);
  const laterB = await linkDeviceRespond(ctx, laterA.code, laterA.message);
  await assert.rejects(linkDeviceOpen(laterB.state, honestFinal), LinkCodeMismatchError);

  // 4. Swapping just the payload (with an honest confirmation) breaks the AEAD binding.
  const otherFinal = await linkApproverFinish(laterA.state, laterB.message, { symKey: acct.symKey, publicKey: acct.keyset.publicKey });
  await assert.rejects(linkDeviceOpen(laterB.state, { confirm: otherFinal.confirm, payload: honestFinal.payload }));

  // 5. Invalid points are rejected outright.
  await assert.rejects(linkDeviceRespond(ctx, a.code, { ...a.message, y: toB64Url(new Uint8Array(32)) }), LinkProtocolError);
  await assert.rejects(linkDeviceRespond(ctx, a.code, { ...a.message, y: toB64Url(new Uint8Array(32).fill(255)) }), LinkProtocolError);
  await assert.rejects(linkApproverFinish(a.state, { y: a.message.y, confirm: forged.message.confirm, kem: forged.message.kem }, { symKey: acct.symKey, publicKey: acct.keyset.publicKey }), LinkCodeMismatchError, "reflection");
});

test("what the code-checked link replaces: wrapping to a server-supplied public key gives the server the account key", async () => {
  const acct = await account();
  const realDevice = await createSharedKeypair("device");
  const serverKey = await createSharedKeypair("device");
  // Old approval: wrap to whatever public key the server returned for the request.
  const wrapped = await wrapRaw(acct.symKey, await importPublicKey(serverKey.publicKeyJwk));
  assert.deepEqual(await unwrapRaw(wrapped, serverKey.privateKey), acct.symKey);
  await assert.rejects(unwrapRaw(wrapped, realDevice.privateKey));
});

test("ML-KEM: each round has a fresh key, and both its key and ciphertext are authenticated", async () => {
  const acct = await account();
  const secret = { symKey: acct.symKey, publicKey: acct.keyset.publicKey };
  const a = await linkApproverStart(ctx);
  const other = await linkApproverStart(ctx);
  assert.equal(fromB64(a.message.kem).length, 1184);
  assert.notEqual(a.message.kem, other.message.kem);
  const b = await linkDeviceRespond(ctx, a.code, a.message);
  assert.equal(fromB64(b.message.kem).length, 1088);
  // a relay that swaps either one is caught, even though the code and the P-256 messages are right
  const swappedKey = await linkDeviceRespond(ctx, a.code, { ...a.message, kem: other.message.kem });
  await assert.rejects(linkApproverFinish(a.state, swappedKey.message, secret), LinkCodeMismatchError);
  const otherCt = (await linkDeviceRespond(ctx, a.code, a.message)).message.kem;
  await assert.rejects(linkApproverFinish(a.state, { ...b.message, kem: otherCt }, secret), LinkCodeMismatchError);
  // missing or malformed values are refused
  await assert.rejects(linkDeviceRespond(ctx, a.code, { ...a.message, kem: "" }), LinkProtocolError);
  await assert.rejects(linkDeviceRespond(ctx, a.code, { ...a.message, kem: toB64Url(new Uint8Array(1184).fill(255)) }), LinkProtocolError);
  await assert.rejects(linkApproverFinish(a.state, { ...b.message, kem: undefined as unknown as string }, secret), LinkProtocolError);
  await linkDeviceOpen(b.state, await linkApproverFinish(a.state, b.message, secret));
});
