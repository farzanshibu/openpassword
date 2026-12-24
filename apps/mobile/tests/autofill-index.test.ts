/**
 * Autofill index format: what the app hands to the native readers (Kotlin OpwStore / Swift OpwIndex).
 *   node --experimental-strip-types --no-warnings --import ./tests/resolve-core.mjs --test tests/*.test.ts
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { addSignInMethod, assertPasskey, createPasskey, ecdsaDerToRaw, fromB64, newId, newItem, newWebsite, sha256, concatBytes, type Item } from "@openpassword/core";
import { buildIndex } from "../src/lib/autofill-index.ts";

const set = (it: Item, label: string, value: string) => {
  const f = it.sections.flatMap((s) => s.fields).find((x) => x.label === label);
  if (!f) throw new Error(label);
  f.value = value;
};

function fixtures() {
  const login = newItem("LOGIN", "v1");
  login.title = "Acme";
  set(login, "username", "alice");
  set(login, "password", "pw-1");
  login.websites = [newWebsite("acme.test"), { ...newWebsite("https://exact.acme.test"), autofill: "exact" }, { ...newWebsite("https://never.test"), autofill: "never" }, newWebsite("androidapp://com.acme.app")];
  login.sections[0].fields.push({ id: newId(), type: "otp", label: "one-time password", value: "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP" });
  const card = newItem("CREDIT_CARD", "v1");
  set(card, "cardholder name", "Mia");
  set(card, "number", "4111 1111 1111 1111");
  set(card, "verification number", "123");
  set(card, "expiry date", "2029-08");
  const ident = newItem("IDENTITY", "v1");
  set(ident, "first name", "Mia");
  set(ident, "last name", "Mobile");
  set(ident, "email", "mia@example.com");
  ident.sections.flatMap((s) => s.fields).find((f) => f.type === "address")!.address = { street: "1 Loop", city: "Cupertino", state: "CA", zip: "95014", country: "US" };
  const archived = newItem("LOGIN", "v1");
  archived.title = "Old";
  archived.archivedAt = 1;
  const note = newItem("SECURE_NOTE", "v1");
  return { login, card, ident, archived, note };
}

test("logins: urls with match mode, android packages, 'never' left out, secrets split from meta", () => {
  const { login } = fixtures();
  const { meta, secrets } = buildIndex([login], { id: "acct", name: "Family", email: "a@b.c" }, 42);
  assert.equal(meta.v, 1);
  assert.equal(meta.writtenAt, 42);
  const e = meta.entries[0];
  assert.deepEqual(e.urls, [{ url: "https://acme.test", match: "default", domain: "acme.test" }, { url: "https://exact.acme.test", match: "exact", domain: "acme.test" }]);
  assert.deepEqual(e.apps, ["com.acme.app"]);
  assert.equal(e.username, "alice");
  assert.equal(e.hasPassword, true);
  assert.equal(e.hasOtp, true);
  assert.equal(JSON.stringify(meta).includes("pw-1"), false, "no password in meta");
  assert.equal(JSON.stringify(meta).includes("JBSWY3DPEHPK3PXP"), false, "no TOTP secret in meta");
  assert.equal(secrets.entries[login.id].password, "pw-1");
  assert.match(secrets.entries[login.id].otp!, /^otpauth:/);
});

test("cards and identities: last 4 in meta, full values only in secrets", () => {
  const { card, ident } = fixtures();
  const { meta, secrets } = buildIndex([card, ident], { id: "a", name: "n", email: "e" });
  const c = meta.entries.find((x) => x.type === "card")!;
  assert.equal(c.subtitle, "Visa •••• 1111");
  assert.equal(JSON.stringify(meta).includes("4111111111111111"), false);
  assert.deepEqual(secrets.entries[card.id].card, { holder: "Mia", number: "4111111111111111", cvv: "123", expMonth: "08", expYear: "2029", type: "Visa" });
  const id = secrets.entries[ident.id].identity!;
  assert.equal(id.fullName, "Mia Mobile");
  assert.equal(id.city, "Cupertino");
  assert.equal(meta.entries.find((x) => x.type === "identity")!.subtitle, "Mia Mobile · mia@example.com");
});

test("archived/trashed items and other categories are not in the index", () => {
  const { archived, note } = fixtures();
  const trashed = newItem("LOGIN", "v1");
  trashed.trashedAt = 5;
  assert.equal(buildIndex([archived, note, trashed], { id: "a", name: "n", email: "e" }).meta.entries.length, 0);
});

test("passkeys: ids in meta, private key in secrets; native readers can sign with x/y/d (same as core)", async () => {
  const { login } = fixtures();
  const c = await createPasskey({ rp: { id: "acme.test" }, user: { id: "dXNlcg", name: "alice" }, challenge: "Y2g", origin: "https://acme.test" });
  login.sections[0].fields.push({ id: newId(), type: "passkey", label: "passkey", value: "alice", passkey: c.passkey });
  const { meta, secrets } = buildIndex([login], { id: "a", name: "n", email: "e" });
  assert.deepEqual(meta.entries[0].passkeys, [{ credentialId: c.passkey.credentialId, rpId: "acme.test", userName: "alice", userHandle: c.passkey.userHandle }]);
  assert.equal(JSON.stringify(meta).includes(c.passkey.privateKeyJwk.d!), false, "private key not in meta");
  const s = secrets.entries[login.id].passkeys![0];
  assert.ok("d" in s);
  assert.equal(s.d, c.passkey.privateKeyJwk.d);
  // what Kotlin/Swift rebuild from (d, x, y) must be the same key: sign with core, verify with the public x/y
  const a = await assertPasskey({ ...c.passkey, privateKeyJwk: { kty: "EC", crv: "P-256", d: s.d, x: s.x, y: s.y } }, { challenge: "YQ", origin: "https://acme.test" });
  const pub = await crypto.subtle.importKey("jwk", { kty: "EC", crv: "P-256", x: s.x, y: s.y }, { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
  const ok = await crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, pub, ecdsaDerToRaw(a.signature), concatBytes(a.authenticatorData, await sha256(a.clientDataJSON)));
  assert.equal(ok, true);
  // authenticator data layout the native code reproduces: rpIdHash ‖ flags(UP|UV|BE|BS = 0x1d) ‖ signCount 0
  assert.equal(a.authenticatorData[32], 0x1d);
  assert.deepEqual([...a.authenticatorData.slice(0, 32)], [...(await sha256("acme.test"))]);
  void fromB64;
});

test("passkeys with PRF: the secrets are in secrets only, and absent for passkeys without", async () => {
  const login = newItem("LOGIN", "v1");
  const o = { rp: { id: "acme.test" }, user: { id: "dXNlcg", name: "alice" }, challenge: "Y2g", origin: "https://acme.test" };
  const [withPrf, without] = [await createPasskey({ ...o, prf: {} }), await createPasskey(o)];
  for (const c of [withPrf, without]) login.sections[0].fields.push({ id: newId(), type: "passkey", label: "passkey", value: "alice", passkey: c.passkey });
  const { meta, secrets } = buildIndex([login], { id: "a", name: "n", email: "e" });
  assert.deepEqual(secrets.entries[login.id].passkeys!.map((p) => p.hmac), [withPrf.passkey.hmac, undefined]);
  assert.equal(JSON.stringify(meta).includes(withPrf.passkey.hmac!.uv), false, "not in meta");
});

test("post-quantum passkeys: algorithm in meta, seed in secrets; unusable keys are left out", async () => {
  const { login } = fixtures();
  const c = await createPasskey({ rp: { id: "acme.test" }, user: { id: "dXNlcg", name: "alice" }, challenge: "Y2g", origin: "https://acme.test", alg: -49 });
  const jwk = c.passkey.privateKeyJwk as unknown as { pub: string; priv: string };
  login.sections[0].fields.push({ id: newId(), type: "passkey", label: "passkey", value: "alice", passkey: c.passkey });
  login.sections[0].fields.push({ id: newId(), type: "passkey", label: "passkey", value: "broken", passkey: { ...c.passkey, credentialId: "x", privateKeyJwk: { kty: "OKP" } } });
  const { meta, secrets } = buildIndex([login], { id: "a", name: "n", email: "e" });
  assert.deepEqual(meta.entries[0].passkeys, [{ credentialId: c.passkey.credentialId, rpId: "acme.test", userName: "alice", userHandle: c.passkey.userHandle, alg: "ML-DSA-65" }]);
  assert.equal(JSON.stringify(meta).includes(jwk.priv), false, "seed not in meta");
  assert.deepEqual(secrets.entries[login.id].passkeys, [{ credentialId: c.passkey.credentialId, rpId: "acme.test", userHandle: c.passkey.userHandle, userName: "alice", alg: "ML-DSA-65", seed: jwk.priv, signCount: 0 }]);
});

test("sign-in methods: listed on the login entry (reminders), nothing secret", () => {
  const it = addSignInMethod({ ...newItem("LOGIN", "v1"), title: "Figma", websites: [newWebsite("https://figma.com")] }, "google", "me@gmail.com");
  const { meta, secrets } = buildIndex([it], { id: "a", name: "n", email: "e" });
  assert.deepEqual(meta.entries[0].signIn, [{ provider: "google", name: "Google", account: "me@gmail.com" }]);
  assert.equal(meta.entries[0].hasPassword, false);
  assert.deepEqual(secrets.entries[it.id], {});
});

test("templates aren't filled anywhere", () => {
  const { login, card, ident } = fixtures();
  const { meta, secrets } = buildIndex([login, card, ident].map((i): Item => ({ ...i, template: true })), { id: "a", name: "n", email: "e" });
  assert.deepEqual([meta.entries, secrets.entries], [[], {}]);
});
