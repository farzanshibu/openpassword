import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { fromB64, toB64, toHex } from "./encoding.ts";
import {
  generateKemKeyPair,
  isPublicKeyJwk,
  isWrappedKey,
  kemUnwrap,
  kemWrap,
  publicKeyBytes,
  publicKeyHandle,
  xwingDecapsulate,
  xwingEncapsulate,
  xwingPublicKey,
} from "./kem.ts";

const hex = (s: string) => new Uint8Array(Buffer.from(s, "hex"));

// draft-connolly-cfrg-xwing-kem, Appendix C (spec/test-vectors.json of the draft's repository)
test("X-Wing matches the draft's test vectors", () => {
  const vectors = JSON.parse(readFileSync(new URL("./fixtures/xwing-vectors.json", import.meta.url), "utf8")) as Record<string, string>[];
  assert.equal(vectors.length, 3);
  for (const v of vectors) {
    assert.equal(v.sk, v.seed, "the private key is the seed");
    assert.equal(toHex(xwingPublicKey(hex(v.seed))), v.pk);
    const { cipherText, sharedSecret } = xwingEncapsulate(hex(v.pk), hex(v.eseed));
    assert.equal(toHex(cipherText), v.ct);
    assert.equal(toHex(sharedSecret), v.ss);
    assert.equal(toHex(xwingDecapsulate(hex(v.ct), hex(v.seed))), v.ss);
  }
});

test("wrap: only the recipient, only for the same purpose, and no changed bytes", async () => {
  const alice = generateKemKeyPair();
  const bob = generateKemKeyPair();
  const key = crypto.getRandomValues(new Uint8Array(32));
  const wrapped = await kemWrap(key, alice.publicKey, "key");
  assert.ok(isWrappedKey(wrapped));
  assert.deepEqual(await kemUnwrap(wrapped, alice.privateKey, "key"), key);
  assert.notEqual(await kemWrap(key, alice.publicKey, "key"), wrapped, "randomized");
  await assert.rejects(kemUnwrap(wrapped, bob.privateKey, "key"));
  await assert.rejects(kemUnwrap(wrapped, alice.privateKey, "account-key"), "domain separation");
  const raw = fromB64(wrapped);
  for (const at of [0, 1, 1100, 1121, raw.length - 1]) {
    const bad = raw.slice();
    bad[at] ^= 1;
    await assert.rejects(kemUnwrap(toB64(bad), alice.privateKey, "key"), `byte ${at}`);
  }
  await assert.rejects(kemUnwrap(toB64(raw.slice(0, 100)), alice.privateKey, "key"));
});

test("public keys are checked, and only X-Wing is accepted", async () => {
  const { publicKeyJwk, publicKey, privateKey } = generateKemKeyPair();
  assert.ok(isPublicKeyJwk(publicKeyJwk));
  assert.equal(publicKeyBytes(publicKeyJwk).length, 1216);
  assert.equal(isPublicKeyJwk({ kty: "RSA", n: "AQAB", e: "AQAB" }), false);
  assert.equal(isPublicKeyJwk({ ...publicKeyJwk, alg: "ML-KEM-768" }), false);
  assert.equal(isPublicKeyJwk({ ...publicKeyJwk, priv: "x" }), false);
  assert.equal(isPublicKeyJwk({ ...publicKeyJwk, pub: publicKeyJwk.pub.slice(4) }), false);
  // an ML-KEM coefficient out of range (FIPS 203's encapsulation key check)
  assert.equal(isPublicKeyJwk({ ...publicKeyJwk, pub: "_".repeat(1600) + publicKeyJwk.pub.slice(1600) }), false);
  assert.equal(isWrappedKey("x"), false);
  // handles can't be copied, and nothing else passes for one
  await assert.rejects(kemWrap(new Uint8Array(32), structuredClone({ ...publicKey }) as CryptoKey, "key"));
  await assert.rejects(kemWrap(new Uint8Array(32), privateKey, "key"));
  assert.throws(() => publicKeyHandle(new Uint8Array(10)));
});
