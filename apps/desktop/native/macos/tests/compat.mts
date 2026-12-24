/**
 * The JavaScript half of the extension compatibility test (see scripts/test-autofill-compat.mjs).
 *   make <dir>    an autofill file exactly as the web app writes it (real account keys, @openpassword/core crypto)
 *   verify <dir>  checks what the Swift code produced
 */
import assert from "node:assert/strict";
import { readFileSync, readdirSync, writeFileSync } from "node:fs";
import path from "node:path";
import { ml_dsa65, ml_dsa87 } from "@noble/post-quantum/ml-dsa.js";
import {
  assertPasskey,
  createAccountMaterial,
  createPasskey,
  decryptJSON,
  ecdsaDerToRaw,
  encryptBytes,
  encryptJSON,
  fromB64,
  generateSecretKey,
  importAesKey,
  mlDsaCose,
  parseOtp,
  passkeyPrf,
  passkeyPublicKeySpki,
  randomBytes,
  sha256,
  toB64,
  totp,
  type PasskeyData,
} from "../../../../../packages/core/src/index.ts";

const [, , cmd, dir] = process.argv;
const AAD = { index: "OPW-AUTOFILL-INDEX", key: "OPW-AUTOFILL-KEY", pending: "OPW-AUTOFILL-PENDING" };
const OTP = "otpauth://totp/Acme:alice%40acme.test?secret=JBSWY3DPEHPK3PXP&issuer=Acme";

if (cmd === "make") {
  const email = "Alice@Example.com";
  const password = "  correct horse — battery staple ü  "; // NFKD + trim, non-ASCII on purpose
  const secretKey = generateSecretKey();
  const m = await createAccountMaterial(email, password, secretKey);
  const k = randomBytes(32);
  const kKey = await importAesKey(k);
  const pk = await createPasskey({ rp: { id: "acme.test", name: "Acme" }, user: { id: toB64(new TextEncoder().encode("alice-handle")), name: "alice@acme.test" }, challenge: toB64(randomBytes(32)), origin: "https://acme.test", prf: {} });
  const old = await createPasskey({ rp: { id: "acme.test", name: "Acme" }, user: { id: toB64(randomBytes(8)), name: "before-prf" }, challenge: toB64(randomBytes(32)), origin: "https://acme.test" });
  // post-quantum passkeys (ML-DSA-44 has no CryptoKit implementation, so the extension must leave it out)
  const pq = [];
  for (const alg of ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"] as const) {
    const made = await createPasskey({ rp: { id: "acme.test", name: "Acme" }, user: { id: toB64(randomBytes(8)), name: alg }, challenge: toB64(randomBytes(32)), origin: "https://acme.test", alg: mlDsaCose(alg) });
    pq.push({ itemId: "item-acme", title: "Acme", ...pickPasskey(made.passkey), privateKeyJwk: made.passkey.privateKeyJwk });
  }
  const index = {
    v: 1,
    logins: [
      { id: "item-acme", title: "Acme", username: "alice@acme.test", password: 'p"w\\ü😀', urls: ["https://acme.test/login"], otp: OTP },
      { id: "item-other", title: "Other", username: "bob", password: "x", urls: ["https://other.test"], otp: "" },
    ],
    passkeys: [{ itemId: "item-acme", title: "Acme", ...pickPasskey(pk.passkey) }, { itemId: "item-acme", title: "Acme", ...pickPasskey(old.passkey) }],
    pqPasskeys: pq,
  };
  const file = {
    version: 1,
    server: "https://vault.example.com",
    userId: "user1",
    email: email.toLowerCase(),
    secretKey,
    kdf: { salt: m.salt, iterations: m.iterations },
    encSymKey: m.keyset.encSymKey,
    wrappedKey: await encryptBytes(m.keys.symKey, k, AAD.key),
    index: await encryptJSON(kKey, index, AAD.index),
    updatedAt: Date.now(),
  };
  writeFileSync(path.join(dir, "autofill-v1.json"), JSON.stringify(file));
  const cdh = await sha256(new TextEncoder().encode('{"type":"webauthn.get","challenge":"abc","origin":"https://acme.test"}'));
  writeFileSync(path.join(dir, "expect.json"), JSON.stringify({ password, totpTime: 1_765_000_000_000, clientDataHash: toB64(cdh), rpId: "new.example" }));
  writeFileSync(path.join(dir, "secret.json"), JSON.stringify({ k: toB64(k), passkey: pk.passkey, index }));
  console.log("made");
}

function pickPasskey(p: PasskeyData) {
  const { credentialId, rpId, userHandle, userName, userDisplayName, privateKeyJwk, signCount, hmac } = p;
  const { kty, crv, x, y, d } = privateKeyJwk as Required<JsonWebKey>;
  return { credentialId, rpId, userHandle, userName, userDisplayName, privateKeyJwk: { kty, crv, x, y, d }, signCount, ...(hmac ? { hmac } : {}) };
}

/** Tiny CBOR decoder: enough for attestation objects and COSE keys. */
function cbor(buf: Uint8Array): unknown {
  let i = 0;
  const read = (): unknown => {
    const b = buf[i++];
    const major = b >> 5;
    let n = b & 31;
    if (n === 24) n = buf[i++];
    else if (n === 25) (n = (buf[i] << 8) | buf[i + 1]), (i += 2);
    else if (n === 26) (n = ((buf[i] << 24) >>> 0) + (buf[i + 1] << 16) + (buf[i + 2] << 8) + buf[i + 3]), (i += 4);
    if (major === 0) return n;
    if (major === 1) return -1 - n;
    if (major === 2) return buf.slice(i, (i += n));
    if (major === 3) return new TextDecoder().decode(buf.slice(i, (i += n)));
    if (major === 4) return Array.from({ length: n }, read);
    if (major === 5) {
      const m = new Map<unknown, unknown>();
      for (let j = 0; j < n; j++) m.set(read(), read());
      return m;
    }
    throw new Error(`unsupported CBOR major ${major}`);
  };
  const v = read();
  assert.equal(i, buf.length, "trailing CBOR bytes");
  return v;
}

if (cmd === "verify") {
  const out = JSON.parse(readFileSync(path.join(dir, "swift-out.json"), "utf8"));
  const secret = JSON.parse(readFileSync(path.join(dir, "secret.json"), "utf8"));
  const expect = JSON.parse(readFileSync(path.join(dir, "expect.json"), "utf8"));

  // 1. password unlock and index decoding
  assert.deepEqual(out.logins, secret.index.logins.map(({ id, title, username, password, urls }: Record<string, unknown>) => ({ id, title, username, password, urls })));
  assert.deepEqual(out.matching, ["item-acme"], "login.acme.test matches acme.test only");
  console.log(`✔ password unlock (2SKD + AES-GCM) matches @openpassword/core — ${out.unlockMs} ms`);

  // 2. TOTP
  assert.equal(out.totp, (await totp(parseOtp(OTP)!, expect.totpTime)).code);
  console.log(`✔ one-time code ${out.totp} matches @openpassword/core`);

  // 3. passkey assertion made in Swift verifies with the stored public key
  const spki = await passkeyPublicKeySpki(secret.passkey);
  const pub = await crypto.subtle.importKey("spki", spki, { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
  const authData = fromB64(out.assertion.authenticatorData);
  const signed = new Uint8Array([...authData, ...fromB64(expect.clientDataHash)]);
  assert.ok(await crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, pub, ecdsaDerToRaw(fromB64(out.assertion.signature)), signed), "assertion signature");
  assert.deepEqual([...authData.slice(0, 32)], [...(await sha256("acme.test"))], "rpIdHash");
  assert.equal(authData[32], 0x1d, "flags UP|UV|BE|BS");
  console.log("✔ passkey assertion signed in Swift verifies with WebCrypto");

  // 3b. post-quantum passkeys (macOS 26 and later)
  const keys = Object.fromEntries((secret.index.pqPasskeys as PasskeyData[]).map((p) => [(p.privateKeyJwk as unknown as { alg: string }).alg, fromB64((p.privateKeyJwk as unknown as { pub: string }).pub)]));
  assert.deepEqual(out.pq.map((a: { alg: string }) => a.alg), out.pqSupported ? ["ML-DSA-65", "ML-DSA-87"] : []);
  for (const a of out.pq as { alg: string; authenticatorData: string; signature: string }[]) {
    const signedPq = new Uint8Array([...fromB64(a.authenticatorData), ...fromB64(expect.clientDataHash)]);
    assert.ok((a.alg === "ML-DSA-65" ? ml_dsa65 : ml_dsa87).verify(fromB64(a.signature), signedPq, keys[a.alg]), a.alg);
  }
  console.log(out.pqSupported ? "✔ ML-DSA-65 and ML-DSA-87 assertions signed by CryptoKit verify; ML-DSA-44 isn't offered" : "✔ post-quantum passkeys aren't offered before macOS 26");

  // 3c. WebAuthn PRF
  const salt = { first: toB64(new TextEncoder().encode("a salt of any length")) };
  assert.equal(out.prf, (await passkeyPrf(secret.passkey, salt))!.first);
  console.log("✔ PRF output matches @openpassword/core; passkeys from before it still load");

  // 4. passkey registration: attestation object and the queued vault entry
  const att = cbor(fromB64(out.registration.attestationObject)) as Map<string, unknown>;
  assert.equal(att.get("fmt"), "none");
  const ad = att.get("authData") as Uint8Array;
  assert.deepEqual([...ad.slice(0, 32)], [...(await sha256("new.example"))]);
  assert.equal(ad[32], 0x5d, "flags UP|UV|BE|BS|AT");
  assert.equal(new DataView(ad.buffer, ad.byteOffset).getUint32(33), 0, "signCount 0");
  assert.equal(Buffer.from(ad.slice(37, 53)).toString("hex"), "d62b23623db14b38808e359440af1f5e", "OpenPassword AAGUID");
  const idLen = (ad[53] << 8) | ad[54];
  const credId = ad.slice(55, 55 + idLen);
  const cose = cbor(ad.slice(55 + idLen)) as Map<number, unknown>;
  assert.equal(cose.get(1), 2);
  assert.equal(cose.get(3), -7);
  assert.equal(cose.get(-1), 1);

  const pendingDir = path.join(dir, "pending");
  const files = readdirSync(pendingDir).filter((n) => n.endsWith(".json"));
  assert.equal(files.length, 1);
  const pending = JSON.parse(readFileSync(path.join(pendingDir, files[0]), "utf8"));
  assert.equal(`${pending.id}.json`, files[0]);
  const entry = await decryptJSON<{ type: string; passkey: PasskeyData; origin: string }>(await importAesKey(fromB64(secret.k)), pending.blob, AAD.pending);
  assert.equal(entry.type, "passkey");
  assert.equal(entry.origin, "https://new.example");
  const p = entry.passkey;
  assert.equal(p.credentialId, out.registration.credentialId);
  assert.deepEqual([...fromB64(p.credentialId)], [...credId]);
  assert.equal(new TextDecoder().decode(fromB64(p.userHandle)), "user-42");
  assert.equal(p.userName, "carol@example.com");
  assert.deepEqual([...fromB64(p.privateKeyJwk.x!)], [...(cose.get(-2) as Uint8Array)], "JWK x = COSE x");
  assert.deepEqual([...fromB64(p.privateKeyJwk.y!)], [...(cose.get(-3) as Uint8Array)], "JWK y = COSE y");
  assert.deepEqual([...fromB64(p.publicKeyCose)], [...ad.slice(55 + idLen)], "publicKeyCose");
  for (const s of [p.hmac?.uv, p.hmac?.noUv]) assert.equal(fromB64(s!).length, 32, "PRF secrets");
  assert.notEqual(p.hmac!.uv, p.hmac!.noUv);
  assert.equal(out.newPrf, (await passkeyPrf(p, salt))!.first, "the vault's copy of the new passkey gives the site the same PRF output");
  // the web app / browser extension can use the Swift-made passkey: sign with @openpassword/core, verify with its public key
  const a = await assertPasskey(p, { challenge: toB64(randomBytes(16)), origin: "https://new.example" });
  const pub2 = await crypto.subtle.importKey("spki", await passkeyPublicKeySpki(p), { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
  const signed2 = new Uint8Array([...a.authenticatorData, ...(await sha256(a.clientDataJSON))]);
  assert.ok(await crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, pub2, ecdsaDerToRaw(a.signature), signed2));
  console.log("✔ passkey created in Swift: valid attestation, queued encrypted, usable by @openpassword/core");
}
