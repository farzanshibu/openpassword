import assert from "node:assert/strict";
import { createPublicKey, verify } from "node:crypto";
import { test } from "node:test";
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import { sha256 } from "./crypto.ts";
import { concatBytes, fromB64 } from "./encoding.ts";
import { passkeyFromPkcs8, passkeyToPkcs8 } from "./import/passkeys.ts";
import { distanceMeters, nearbyItems, newLocation, parseCoordinates } from "./locations.ts";
import { newItem } from "./items.ts";
import { COSE_ALG_ES256, assertPasskey, createPasskey, passkeyPublicKeySpki, pickPasskeyAlgorithm } from "./passkey.ts";
import { itemExpiry } from "./watchtower.ts";

const o = { rp: { id: "example.com" }, user: { id: "dQ", name: "me" }, challenge: "YWJj", origin: "https://example.com" };

test("post-quantum passkeys: created, signed with, exported and imported again", async () => {
  for (const [alg, pubLen, sigLen] of [[-48, 1312, 2420], [-49, 1952, 3309], [-50, 2592, 4627]]) {
    const c = await createPasskey({ ...o, alg });
    assert.equal(c.publicKeyAlgorithm, alg);
    const a = await assertPasskey(c.passkey, o);
    assert.equal(a.signature.length, sigLen);
    const spki = await passkeyPublicKeySpki(c.passkey);
    assert.deepEqual(spki, c.publicKeySpki);
    assert.equal(spki.length, pubLen + 22);
    const signed = concatBytes(a.authenticatorData, await sha256(a.clientDataJSON));
    if (alg === -49) {
      const pub = fromB64((c.passkey.privateKeyJwk as unknown as { pub: string }).pub);
      assert.ok(ml_dsa65.verify(a.signature, signed, pub));
      assert.ok(!ml_dsa65.verify(a.signature, concatBytes(signed, new Uint8Array(1)), pub));
    }
    // an independent implementation (OpenSSL 3.5+), where this Node has one
    let key = null;
    try {
      key = createPublicKey({ key: Buffer.from(spki), format: "der", type: "spki" });
    } catch {
      /* OpenSSL without ML-DSA */
    }
    if (key) assert.ok(verify(null, signed, key, a.signature));
    const back = await passkeyFromPkcs8({ ...c.passkey, pkcs8: await passkeyToPkcs8(c.passkey) });
    assert.deepEqual(back.privateKeyJwk, c.passkey.privateKeyJwk);
    assert.equal(back.publicKeyCose, c.passkey.publicKeyCose);
  }
});

test("passkey algorithm: the site's first choice that's supported", () => {
  const p = (...algs: number[]) => algs.map((alg) => ({ type: "public-key", alg }));
  assert.equal(pickPasskeyAlgorithm(p(-257, -49, -7)), -49);
  assert.equal(pickPasskeyAlgorithm(p(-7, -49)), COSE_ALG_ES256);
  assert.equal(pickPasskeyAlgorithm(undefined), COSE_ALG_ES256);
  assert.equal(pickPasskeyAlgorithm(p(-257)), null);
});

test("expiry alerts: per-field days, off, and the earliest date first", () => {
  const now = new Date("2026-06-15T12:00:00").getTime();
  const item = newItem("LOGIN", "v");
  const add = (label: string, value: string, alertDays?: number) => item.sections[0].fields.push({ id: label, type: "date", label, value, alertDays });
  add("renewal", "2026-08-01");
  assert.equal(itemExpiry(item, now), null, "a plain date isn't an expiry");
  item.sections[0].fields.at(-1)!.alertDays = 60;
  assert.equal(itemExpiry(item, now)?.status, "soon");
  add("expiry date", "2026-06-01", 0);
  assert.equal(itemExpiry(item, now)?.label, "renewal", "0 turns it off");
  item.sections[0].fields.at(-1)!.alertDays = undefined;
  assert.deepEqual([itemExpiry(item, now)?.label, itemExpiry(item, now)?.status], ["expiry date", "expired"]);
});

test("item locations: distance, nearby, coordinates in text", () => {
  const paris = { lat: 48.8584, lng: 2.2945 };
  assert.ok(Math.abs(distanceMeters(paris, { lat: 51.5007, lng: -0.1246 }) - 340_600) < 1500);
  const at = (title: string, lat: number, extra = {}) => ({ ...newItem("LOGIN", "v"), title, locations: [newLocation("x", { lat, lng: 2.2945 })], ...extra });
  assert.deepEqual(nearbyItems([at("far", 48.9), at("b", 48.861), at("a", 48.8585), at("gone", 48.8584, { trashedAt: 1 })], paris).map((n) => n.item.title), ["a", "b"]);
  assert.deepEqual(parseCoordinates("48.8584, 2.2945"), paris);
  assert.deepEqual(parseCoordinates("geo:48.8584,2.2945?z=17"), paris);
  assert.deepEqual(parseCoordinates("https://www.openstreetmap.org/?q=48.8584%2C2.2945"), paris);
  for (const no of ["", "Main Street 5, 10115", "95.1, 2"]) assert.equal(parseCoordinates(no), null, no);
});
