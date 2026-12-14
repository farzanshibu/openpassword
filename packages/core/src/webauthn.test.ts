import assert from "node:assert/strict";
import { test } from "node:test";
import { randomBytes } from "./crypto.ts";
import { fromB64, toB64Url, utf8 } from "./encoding.ts";
import { AUTH_FLAGS, cborEncode, createPasskey, assertPasskey } from "./passkey.ts";
import { WebAuthnError, cborDecode, parseAuthenticatorData, verifyAuthenticationResponse, verifyRegistrationResponse, type CreationOptionsJSON, type RequestOptionsJSON } from "./webauthn.ts";
import { SoftwareSecurityKey } from "./webauthn-soft.ts";

const ORIGIN = "https://vault.example.com";
const RP = "vault.example.com";

function creation(challenge = toB64Url(randomBytes(32))): CreationOptionsJSON {
  return {
    challenge,
    rp: { id: RP, name: "OpenPassword" },
    user: { id: toB64Url(randomBytes(16)), name: "a@example.com", displayName: "A" },
    pubKeyCredParams: [{ type: "public-key", alg: -7 }],
    timeout: 60000,
    excludeCredentials: [],
    authenticatorSelection: { residentKey: "discouraged", userVerification: "discouraged" },
    attestation: "none",
  };
}
const request = (credentialId: string, challenge = toB64Url(randomBytes(32))): RequestOptionsJSON => ({ challenge, rpId: RP, timeout: 60000, allowCredentials: [{ type: "public-key", id: credentialId }], userVerification: "discouraged" });

const code = async (p: Promise<unknown>) => {
  try {
    await p;
  } catch (e) {
    assert.ok(e instanceof WebAuthnError, String(e));
    return e.code;
  }
  return "ok";
};

test("CBOR decoder: round trips the encoder and refuses malformed input", () => {
  const v = cborEncode(new Map<number | string, unknown>([[1, 2], [-1, utf8("x")], ["s", [true, false, null, 300, -70000]]]) as never);
  const d = cborDecode(v) as Map<unknown, unknown>;
  assert.equal(d.get(1), 2);
  assert.deepEqual(d.get(-1), utf8("x"));
  assert.deepEqual(d.get("s"), [true, false, null, 300, -70000]);
  assert.throws(() => cborDecode(new Uint8Array([0x5f])), WebAuthnError, "indefinite length");
  assert.throws(() => cborDecode(new Uint8Array([0x44, 1, 2])), WebAuthnError, "truncated");
  assert.throws(() => cborDecode(new Uint8Array([0xc2, 0x40])), WebAuthnError, "tags");
  assert.throws(() => cborDecode(new Uint8Array([0x01, 0x02])), WebAuthnError, "trailing bytes");
  assert.throws(() => cborDecode(new Uint8Array([0xa2, 0x01, 0x01, 0x01, 0x02])), WebAuthnError, "duplicate keys");
  let deep = new Uint8Array([0x80]);
  for (let i = 0; i < 20; i++) deep = new Uint8Array([0x81, ...deep]);
  assert.throws(() => cborDecode(deep), WebAuthnError, "nesting");
});

test("registration and sign-in with a security key; counter regression is reported", async () => {
  const key = new SoftwareSecurityKey(ORIGIN);
  const opts = creation();
  const reg = await verifyRegistrationResponse(await key.create(opts), { challenge: opts.challenge, origins: [ORIGIN], rpId: RP });
  assert.equal(reg.algorithm, -7);
  assert.equal(reg.backupEligible, false);
  assert.deepEqual(reg.transports, ["usb"]);
  const cred = { id: reg.credentialId, publicKey: reg.publicKey, signCount: reg.signCount };

  const r1 = request(reg.credentialId);
  const ok = await verifyAuthenticationResponse(await key.get(r1), { challenge: r1.challenge, origins: [ORIGIN], rpId: RP, credential: cred });
  assert.equal(ok.signCount, 1);
  assert.equal(ok.cloneWarning, false);
  cred.signCount = ok.signCount;

  const r2 = request(reg.credentialId);
  const cloned = await verifyAuthenticationResponse(await key.get(r2, 0), { challenge: r2.challenge, origins: [ORIGIN], rpId: RP, credential: cred });
  assert.equal(cloned.cloneWarning, true, "a counter that didn't move is a clone signal");
});

test("registration checks: challenge, origin, type, RP ID, user presence, cross-origin", async () => {
  const key = new SoftwareSecurityKey(ORIGIN);
  const opts = creation();
  const resp = await key.create(opts);
  const base = { challenge: opts.challenge, origins: [ORIGIN], rpId: RP };
  assert.equal(await code(verifyRegistrationResponse(resp, { ...base, challenge: toB64Url(randomBytes(32)) })), "challenge");
  assert.equal(await code(verifyRegistrationResponse(resp, { ...base, origins: ["https://evil.example"] })), "origin");
  assert.equal(await code(verifyRegistrationResponse(resp, { ...base, rpId: "example.com" })), "rp_id");
  assert.equal(await code(verifyRegistrationResponse(resp, { ...base, requireUserVerification: true })), "user_verification");
  const cd = JSON.parse(new TextDecoder().decode(fromB64(resp.response.clientDataJSON)));
  const swap = (o: object) => ({ ...resp, response: { ...resp.response, clientDataJSON: toB64Url(utf8(JSON.stringify(o))) } });
  assert.equal(await code(verifyRegistrationResponse(swap({ ...cd, type: "webauthn.get" }), base)), "client_data_type");
  assert.equal(await code(verifyRegistrationResponse(swap({ ...cd, crossOrigin: true }), base)), "cross_origin");
  assert.equal(await code(verifyRegistrationResponse({ ...resp, id: toB64Url(randomBytes(32)) }, base)), "malformed");

  const noUp = new SoftwareSecurityKey(ORIGIN);
  noUp.flags = 0;
  const o2 = creation();
  assert.equal(await code(verifyRegistrationResponse(await noUp.create(o2), { ...base, challenge: o2.challenge })), "user_presence");
});

test("assertion checks: signature, origin, RP ID, wrong credential, challenge", async () => {
  const key = new SoftwareSecurityKey(ORIGIN);
  const other = new SoftwareSecurityKey(ORIGIN);
  const o = creation();
  const reg = await verifyRegistrationResponse(await key.create(o), { challenge: o.challenge, origins: [ORIGIN], rpId: RP });
  const o2 = creation();
  const reg2 = await verifyRegistrationResponse(await other.create(o2), { challenge: o2.challenge, origins: [ORIGIN], rpId: RP });
  const cred = { id: reg.credentialId, publicKey: reg.publicKey, signCount: 0 };
  const r = request(reg.credentialId);
  const resp = await key.get(r);
  const base = { challenge: r.challenge, origins: [ORIGIN], rpId: RP, credential: cred };
  assert.equal(await code(verifyAuthenticationResponse(resp, { ...base, challenge: toB64Url(randomBytes(32)) })), "challenge");
  assert.equal(await code(verifyAuthenticationResponse(resp, { ...base, origins: ["http://localhost:3000"] })), "origin");
  assert.equal(await code(verifyAuthenticationResponse(resp, { ...base, rpId: "other.example.com" })), "rp_id");
  assert.equal(await code(verifyAuthenticationResponse(resp, { ...base, credential: { ...cred, publicKey: reg2.publicKey } })), "signature", "another key's public key");
  assert.equal(await code(verifyAuthenticationResponse(resp, { ...base, credential: { ...cred, id: reg2.credentialId } })), "credential");
  const sig = fromB64(resp.response.signature);
  sig[sig.length - 1] ^= 1;
  assert.equal(await code(verifyAuthenticationResponse({ ...resp, response: { ...resp.response, signature: toB64Url(sig) } }, base)), "signature");
  assert.equal(await code(verifyAuthenticationResponse(resp, base)), "ok");
});

test("works with OpenPassword's own synced passkeys (counter 0, backup flags)", async () => {
  const challenge = toB64Url(randomBytes(32));
  const created = await createPasskey({ rp: { id: RP }, user: { id: toB64Url(randomBytes(16)), name: "a" }, challenge, origin: ORIGIN });
  const reg = await verifyRegistrationResponse(
    { id: created.passkey.credentialId, rawId: created.passkey.credentialId, type: "public-key", response: { clientDataJSON: toB64Url(created.clientDataJSON), attestationObject: toB64Url(created.attestationObject) } },
    { challenge, origins: [ORIGIN], rpId: RP },
  );
  assert.equal(reg.backupEligible, true);
  const ad = parseAuthenticatorData(created.authenticatorData);
  assert.ok(ad.flags & AUTH_FLAGS.BE);
  const ch2 = toB64Url(randomBytes(32));
  const a = await assertPasskey(created.passkey, { challenge: ch2, origin: ORIGIN });
  const v = await verifyAuthenticationResponse(
    { id: created.passkey.credentialId, rawId: created.passkey.credentialId, type: "public-key", response: { clientDataJSON: toB64Url(a.clientDataJSON), authenticatorData: toB64Url(a.authenticatorData), signature: toB64Url(a.signature) } },
    { challenge: ch2, origins: [ORIGIN], rpId: RP, credential: { id: reg.credentialId, publicKey: reg.publicKey, signCount: 0 } },
  );
  assert.equal(v.cloneWarning, false, "synced passkeys keep the counter at 0");
});
