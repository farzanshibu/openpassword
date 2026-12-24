import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { sha256 } from "./crypto.ts";
import { concatBytes, fromB64, fromUtf8, toB64Url, toHex } from "./encoding.ts";
import {
  AUTH_FLAGS,
  COSE_ALG_ES256,
  PASSKEY_AAGUID,
  assertPasskey,
  cborEncode,
  createPasskey,
  ecdsaDerToRaw,
  ecdsaRawToDer,
  isPasskeyOrigin,
  isRpIdValidForOrigin,
  passkeyPrf,
  passkeyPublicKeySpki,
  prfInputsFor,
  type CborValue,
} from "./passkey.ts";
import type { PasskeyData } from "./types.ts";

// ───────────── minimal CBOR decoder (test-only) ─────────────

type Decoded = number | string | boolean | null | Uint8Array | Decoded[] | Map<Decoded, Decoded>;

function cborDecode(bytes: Uint8Array): Decoded {
  let p = 0;
  const arg = (info: number): number => {
    if (info < 24) return info;
    const n = info === 24 ? 1 : info === 25 ? 2 : info === 26 ? 4 : info === 27 ? 8 : -1;
    if (n < 0) throw new Error(`unsupported additional info ${info}`);
    let v = 0;
    for (let i = 0; i < n; i++) v = v * 256 + bytes[p++];
    return v;
  };
  const item = (): Decoded => {
    const b = bytes[p++];
    const major = b >> 5;
    const info = b & 0x1f;
    if (major === 7) {
      if (info === 20) return false;
      if (info === 21) return true;
      if (info === 22) return null;
      throw new Error(`unsupported simple value ${info}`);
    }
    const a = arg(info);
    switch (major) {
      case 0:
        return a;
      case 1:
        return -1 - a;
      case 2:
        return bytes.slice(p, (p += a));
      case 3:
        return fromUtf8(bytes.slice(p, (p += a)));
      case 4:
        return Array.from({ length: a }, item);
      case 5: {
        const m = new Map<Decoded, Decoded>();
        for (let i = 0; i < a; i++) {
          const k = item();
          m.set(k, item());
        }
        return m;
      }
    }
    throw new Error(`unsupported major type ${major}`);
  };
  const v = item();
  if (p !== bytes.length) throw new Error("trailing bytes");
  return v;
}

function parseAuthData(a: Uint8Array) {
  const dv = new DataView(a.buffer, a.byteOffset, a.byteLength);
  const out: {
    rpIdHash: Uint8Array;
    flags: number;
    signCount: number;
    aaguid?: Uint8Array;
    credentialId?: Uint8Array;
    cose?: Map<Decoded, Decoded>;
  } = { rpIdHash: a.slice(0, 32), flags: a[32], signCount: dv.getUint32(33) };
  if (out.flags & AUTH_FLAGS.AT) {
    out.aaguid = a.slice(37, 53);
    const len = dv.getUint16(53);
    out.credentialId = a.slice(55, 55 + len);
    out.cose = cborDecode(a.slice(55 + len)) as Map<Decoded, Decoded>;
  } else assert.equal(a.length, 37, "assertion authenticatorData has no attested data");
  return out;
}

const hex = (s: string) => new Uint8Array((s.match(/../g) ?? []).map((h) => parseInt(h, 16)));

// ───────────── CBOR ─────────────

test("CBOR encoder matches RFC 8949 examples and sorts map keys canonically", () => {
  const cases: [CborValue, string][] = [
    [0, "00"],
    [23, "17"],
    [24, "1818"],
    [100, "1864"],
    [1000, "1903e8"],
    [1000000, "1a000f4240"],
    [1000000000000, "1b000000e8d4a51000"],
    [-1, "20"],
    [-10, "29"],
    [-100, "3863"],
    [-1000, "3903e7"],
    ["", "60"],
    ["a", "6161"],
    ["IETF", "6449455446"],
    ["ü", "62c3bc"],
    [new Uint8Array([1, 2, 3, 4]), "4401020304"],
    [[], "80"],
    [[1, 2, 3], "83010203"],
    [{}, "a0"],
    [new Map<CborValue, CborValue>([[1, 2], [3, 4]]), "a201020304"],
    [{ a: 1, b: [2, 3] }, "a26161016162820203"],
    [true, "f5"],
    [false, "f4"],
    [null, "f6"],
  ];
  for (const [v, h] of cases) assert.equal(toHex(cborEncode(v)), h, JSON.stringify(v));
  // canonical order: shorter keys first, then bytewise ("fmt" < "attStmt" < "authData"; 1 < 3 < -1 < -2 < -3)
  assert.equal(toHex(cborEncode({ authData: 0, fmt: 0, attStmt: 0 })), toHex(cborEncode(new Map<CborValue, CborValue>([["fmt", 0], ["attStmt", 0], ["authData", 0]]))));
  const m = cborDecode(cborEncode(new Map<CborValue, CborValue>([[-3, 0], [-1, 0], [3, 0], [-2, 0], [1, 0]]))) as Map<Decoded, Decoded>;
  assert.deepEqual([...m.keys()], [1, 3, -1, -2, -3]);
  assert.throws(() => cborEncode(1.5));
});

// ───────────── DER ─────────────

test("ECDSA raw → DER handles leading zeros and high bits, and round-trips", () => {
  const r = hex("00".repeat(2) + "7f" + "11".repeat(29)); // two leading zeros, top bit clear
  const s = hex("80" + "22".repeat(31)); // top bit set → needs a 0x00 pad byte
  const der = ecdsaRawToDer(concatBytes(r, s));
  assert.equal(der[0], 0x30);
  assert.equal(der[1], der.length - 2);
  assert.equal(der[2], 0x02);
  assert.equal(der[3], 30, "r is stripped to 30 bytes");
  assert.equal(der[4], 0x7f);
  const sOff = 4 + 30;
  assert.equal(der[sOff], 0x02);
  assert.equal(der[sOff + 1], 33, "s gets a leading zero");
  assert.equal(der[sOff + 2], 0x00);
  assert.equal(der[sOff + 3], 0x80);
  assert.deepEqual(ecdsaDerToRaw(der), concatBytes(r, s));
  // all-zero integer encodes as a single 0x00
  const zero = ecdsaRawToDer(new Uint8Array(64));
  assert.equal(toHex(zero), "3006020100020100");
  assert.deepEqual(ecdsaDerToRaw(zero), new Uint8Array(64));
  assert.throws(() => ecdsaRawToDer(new Uint8Array(63)));
});

// ───────────── RP ID rules ─────────────

test("RP ID must be the origin host or a registrable suffix of it, on https or localhost", () => {
  assert.ok(isRpIdValidForOrigin("example.com", "https://example.com"));
  assert.ok(isRpIdValidForOrigin("example.com", "https://login.example.com"));
  assert.ok(isRpIdValidForOrigin("login.example.com", "https://login.example.com:8443"));
  assert.ok(isRpIdValidForOrigin("localhost", "http://localhost:5555"));
  assert.ok(isRpIdValidForOrigin("example.co.uk", "https://www.example.co.uk"));
  assert.ok(!isRpIdValidForOrigin("example.com", "http://example.com"), "plain http is not a secure origin");
  assert.ok(!isRpIdValidForOrigin("other.com", "https://example.com"));
  assert.ok(!isRpIdValidForOrigin("ample.com", "https://example.com"));
  assert.ok(!isRpIdValidForOrigin("login.example.com", "https://example.com"), "can't claim a subdomain");
  assert.ok(!isRpIdValidForOrigin("com", "https://example.com"), "TLD");
  assert.ok(!isRpIdValidForOrigin("co.uk", "https://example.co.uk"), "public suffix");
  assert.ok(!isRpIdValidForOrigin("github.io", "https://me.github.io"), "shared hosting suffix");
  assert.ok(!isRpIdValidForOrigin("127.0.0.1", "https://127.0.0.1"));
  assert.ok(isPasskeyOrigin("https://a.b"));
  assert.ok(isPasskeyOrigin("http://app.localhost:3000"));
  assert.ok(!isPasskeyOrigin("http://192.168.1.2"));
  assert.ok(!isPasskeyOrigin("chrome-extension://abc"));
});

// ───────────── create + assert ─────────────

const RP = { id: "example.com", name: "Example" };
const USER = { id: toB64Url(new TextEncoder().encode("user-1234")), name: "alice@example.com", displayName: "Alice" };
const ORIGIN = "https://login.example.com";

test("createPasskey: attestation object, authenticator data and client data follow WebAuthn", async () => {
  const challenge = toB64Url(crypto.getRandomValues(new Uint8Array(32)));
  const c = await createPasskey({ rp: RP, user: USER, challenge, origin: ORIGIN, now: 1234 });

  // clientDataJSON: exact key order, base64url challenge
  assert.equal(fromUtf8(c.clientDataJSON), `{"type":"webauthn.create","challenge":"${challenge}","origin":"${ORIGIN}","crossOrigin":false}`);

  // attestationObject: {"fmt":"none","attStmt":{},"authData":…} in canonical order
  const att = cborDecode(c.attestationObject) as Map<Decoded, Decoded>;
  assert.deepEqual([...att.keys()], ["fmt", "attStmt", "authData"]);
  assert.equal(att.get("fmt"), "none");
  assert.equal((att.get("attStmt") as Map<Decoded, Decoded>).size, 0);
  const authData = att.get("authData") as Uint8Array;
  assert.deepEqual(authData, c.authenticatorData);

  const ad = parseAuthData(authData);
  assert.deepEqual(ad.rpIdHash, await sha256("example.com"));
  assert.equal(ad.flags, AUTH_FLAGS.UP | AUTH_FLAGS.UV | AUTH_FLAGS.BE | AUTH_FLAGS.BS | AUTH_FLAGS.AT);
  assert.equal(ad.flags, 0x5d);
  assert.equal(ad.signCount, 0);
  assert.equal(toHex(ad.aaguid!), PASSKEY_AAGUID.replace(/-/g, ""));
  assert.equal(ad.credentialId!.length, 16);
  assert.equal(toB64Url(ad.credentialId!), c.passkey.credentialId);
  assert.deepEqual(ad.credentialId, c.rawId);

  // COSE key: kty EC2, alg ES256, crv P-256, x/y match the stored JWK
  const cose = ad.cose!;
  assert.deepEqual([...cose.keys()], [1, 3, -1, -2, -3]);
  assert.equal(cose.get(1), 2);
  assert.equal(cose.get(3), COSE_ALG_ES256);
  assert.equal(cose.get(-1), 1);
  assert.equal(toB64Url(cose.get(-2) as Uint8Array), c.passkey.privateKeyJwk.x);
  assert.equal(toB64Url(cose.get(-3) as Uint8Array), c.passkey.privateKeyJwk.y);
  assert.equal(c.passkey.publicKeyCose, toB64Url(authData.slice(55 + 16)));

  // stored data
  const pk = c.passkey;
  assert.equal(pk.rpId, "example.com");
  assert.equal(pk.rpName, "Example");
  assert.equal(pk.userHandle, USER.id);
  assert.equal(pk.userName, "alice@example.com");
  assert.equal(pk.userDisplayName, "Alice");
  assert.equal(pk.signCount, 0);
  assert.equal(pk.createdAt, 1234);
  assert.deepEqual(Object.keys(pk.privateKeyJwk).sort(), ["crv", "d", "kty", "x", "y"]);

  // getPublicKey() SPKI matches the COSE key
  assert.equal(c.publicKeyAlgorithm, -7);
  const spkiKey = await crypto.subtle.importKey("spki", c.publicKeySpki, { name: "ECDSA", namedCurve: "P-256" }, true, ["verify"]);
  const jwk = await crypto.subtle.exportKey("jwk", spkiKey);
  assert.equal(jwk.x, pk.privateKeyJwk.x);
  assert.equal(jwk.y, pk.privateKeyJwk.y);
  assert.deepEqual(await passkeyPublicKeySpki(pk), c.publicKeySpki);
  assert.deepEqual(c.transports, ["hybrid", "internal"]);
});

test("assertPasskey: signature verifies against the stored public key", async () => {
  const created = await createPasskey({ rp: RP, user: USER, challenge: toB64Url(new Uint8Array(32)), origin: ORIGIN });
  // the vault stores the passkey as JSON
  const stored: PasskeyData = JSON.parse(JSON.stringify(created.passkey));
  const challenge = toB64Url(crypto.getRandomValues(new Uint8Array(32)));
  const a = await assertPasskey(stored, { challenge, origin: ORIGIN });

  assert.equal(fromUtf8(a.clientDataJSON), `{"type":"webauthn.get","challenge":"${challenge}","origin":"${ORIGIN}","crossOrigin":false}`);
  const ad = parseAuthData(a.authenticatorData);
  assert.deepEqual(ad.rpIdHash, await sha256("example.com"));
  assert.equal(ad.flags, 0x1d, "UP | UV | BE | BS, no AT");
  assert.equal(ad.signCount, 0);
  assert.deepEqual(a.rawId, created.rawId);
  assert.deepEqual(a.userHandle, fromB64(USER.id));

  // DER structure
  assert.equal(a.signature[0], 0x30);
  assert.equal(a.signature[1], a.signature.length - 2);
  assert.ok(a.signature.length >= 8 && a.signature.length <= 72);

  // verify like a relying party: COSE/SPKI key, ECDSA P-256 SHA-256 over authData ‖ SHA-256(clientDataJSON)
  const pub = await crypto.subtle.importKey("spki", created.publicKeySpki, { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
  const signed = concatBytes(a.authenticatorData, await sha256(a.clientDataJSON));
  const ok = await crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, pub, ecdsaDerToRaw(a.signature), signed);
  assert.ok(ok, "assertion signature verifies");

  const tampered = new Uint8Array(signed);
  tampered[40] ^= 1;
  assert.ok(!(await crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, pub, ecdsaDerToRaw(a.signature), tampered)));

  // without user verification the UV bit is clear
  const noUv = await assertPasskey(stored, { challenge, origin: ORIGIN, userVerified: false });
  assert.equal(noUv.authenticatorData[32], 0x19);
});

test("assertions from many keys always produce valid DER (covers short r/s)", async () => {
  const created = await createPasskey({ rp: { id: "localhost" }, user: USER, challenge: "AAAA", origin: "http://localhost:5555" });
  assert.equal(created.passkey.rpName, "localhost", "rpName defaults to the RP ID");
  const pub = await crypto.subtle.importKey("spki", created.publicKeySpki, { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
  for (let i = 0; i < 40; i++) {
    const a = await assertPasskey(created.passkey, { challenge: toB64Url(new Uint8Array([i])), origin: "http://localhost:5555" });
    const raw = ecdsaDerToRaw(a.signature);
    assert.deepEqual(ecdsaRawToDer(raw), a.signature);
    const signed = concatBytes(a.authenticatorData, await sha256(a.clientDataJSON));
    assert.ok(await crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, pub, raw, signed));
  }
});

// ───────────── PRF extension ─────────────

interface PrfVector {
  uv: string;
  noUv: string;
  first: string;
  second?: string;
  withUv: { first: string; second?: string };
  withoutUv: { first: string; second?: string };
}

test("PRF: known answers shared with the iOS and Android providers", async () => {
  const vectors = JSON.parse(readFileSync(new URL("../../../apps/mobile/tests/prf-vectors.json", import.meta.url), "utf8")) as PrfVector[];
  assert.ok(vectors.length >= 4);
  for (const v of vectors) {
    const passkey = { hmac: { uv: v.uv, noUv: v.noUv } };
    const inputs = { first: v.first, ...(v.second !== undefined ? { second: v.second } : {}) };
    assert.deepEqual(await passkeyPrf(passkey, inputs), v.withUv);
    assert.deepEqual(await passkeyPrf(passkey, inputs, false), v.withoutUv);
  }
});

test("PRF: secrets only for passkeys whose site asked, results only for eval, the same at sign-in", async () => {
  const o = { rp: { id: "example.com" }, user: { id: "dXNlcg", name: "taylor" }, challenge: "AAAA", origin: "https://example.com" };
  const plain = await createPasskey(o);
  assert.equal(plain.passkey.hmac, undefined);
  assert.equal("prf" in plain, false);
  assert.equal(await passkeyPrf(plain.passkey, { first: "AAAA" }), null);

  const asked = await createPasskey({ ...o, prf: {} });
  assert.deepEqual(asked.prf, { enabled: true });
  assert.equal(fromB64(asked.passkey.hmac!.uv).length, 32);
  assert.notEqual(asked.passkey.hmac!.uv, asked.passkey.hmac!.noUv);
  assert.equal(asked.authenticatorData[32] & AUTH_FLAGS.ED, 0, "no extension output in the authenticator data");

  const evaluated = await createPasskey({ ...o, prf: { eval: { first: "AAAA", second: "" } } });
  assert.equal(evaluated.prf!.enabled, true);
  assert.deepEqual(evaluated.prf!.results, await passkeyPrf(evaluated.passkey, { first: "AAAA", second: "" }));
  assert.equal(fromB64(evaluated.prf!.results!.second!).length, 32, "an empty input is a valid one");
});

test("PRF: evalByCredential wins over eval for its own passkey", () => {
  const prf = { eval: { first: "AA" }, evalByCredential: { "-_8": { first: "BB" } } };
  assert.deepEqual(prfInputsFor(prf, "-_8"), { first: "BB" });
  assert.deepEqual(prfInputsFor(prf, "+/8="), { first: "BB" });
  assert.deepEqual(prfInputsFor(prf, "AQID"), { first: "AA" });
  assert.equal(prfInputsFor({ evalByCredential: prf.evalByCredential }, "AQID"), null);
  assert.equal(prfInputsFor({}, "AQID"), null);
});
