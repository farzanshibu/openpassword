/**
 * Account passkeys (sign-in + unlock with PRF) and Duo, against a running server, with the software authenticator
 * from @openpassword/core and a mock Duo (tests/duo-mock.ts).
 *
 *   node --experimental-strip-types --no-warnings tests/passkey-duo.e2e.ts http://localhost:3000 [path/to/.data]
 *
 * The Duo steps need the server started with OPENPASSWORD_TEST_DUO_ALLOW_HTTP=1 (they're skipped otherwise).
 */
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";
import {
  ApiClient,
  ApiError,
  AUTH_FLAGS,
  MfaRequiredError,
  PasskeyMfaRequiredError,
  PasskeyPrfError,
  RECOVERY_AAD,
  createAccountMaterial,
  createRecoveryCode,
  createSharedKeypair,
  deriveRecoveryCodeKeys,
  encryptBytes,
  fromB64,
  generateSecretKey,
  login,
  newVaultRecord,
  openRecoveryCodeSymKey,
  parseOtp,
  parseRecoveryCode,
  passkeyLogin,
  passwordMaterial,
  rawSymKey,
  registerAccountPasskey,
  rewrapSymKey,
  splitPrf,
  srpAuthenticate,
  srpClientProof,
  toB64,
  toB64Url,
  totp,
  wrapVaultKey,
  type AuthenticationResponseJSON,
} from "../../../packages/core/src/index.ts";
import { SoftwareSecurityKey } from "../../../packages/core/src/webauthn-soft.ts";
import { DUO_CLIENT_ID, DUO_CLIENT_SECRET, completeDuoPrompt, startDuoMock } from "./duo-mock.ts";

const BASE = process.argv[2] ?? "http://localhost:3000";
const DATA = process.argv[3] ?? path.join(process.cwd(), ".data");
const ORIGIN = new URL(BASE).origin;
const run = Date.now().toString(36);
let passed = 0;
const step = async (name: string, fn: () => Promise<void>) => {
  await fn();
  passed++;
  console.log(`  ✓ ${name}`);
};
const code = (c: string) => (e: unknown) => {
  assert.ok(e instanceof ApiError, `expected ApiError ${c}, got ${e}`);
  assert.equal(e.code, c);
  return true;
};

let ips = 0;
const block = 100 + (Date.now() % 100);
/** A client of its own "IP address", recording what it sends (to check nothing secret leaves). */
function client(token?: string) {
  const ip = `10.${block}.${(ips >> 8) & 255}.${++ips & 255}`;
  const sent: string[] = [];
  const api = new ApiClient({
    baseUrl: BASE,
    token: token ?? null,
    fetch: (input, init = {}) => {
      const h = new Headers(init.headers);
      h.set("x-forwarded-for", ip);
      if (typeof init.body === "string") sent.push(init.body);
      return fetch(input, { ...init, headers: h });
    },
  });
  return Object.assign(api, { sent });
}

const mailsTo = (to: string) => {
  const dir = path.join(DATA, "outbox");
  return fs.readdirSync(dir).filter((f) => f.includes(to.replace(/[^a-z0-9@.]/gi, "_"))).sort().map((f) => fs.readFileSync(path.join(dir, f), "utf8"));
};
const lastMail = (to: string) => mailsTo(to).at(-1) ?? "";

function dbRun(sql: string, ...params: (string | number | null)[]) {
  const db = new DatabaseSync(path.join(DATA, "openpassword.db"), { timeout: 5000 });
  try {
    return db.prepare(sql).run(...params);
  } finally {
    db.close();
  }
}

async function signup(name: string, opts: { type?: "individual" | "business"; inviteToken?: string } = {}) {
  const email = `${name}-${run}@example.com`;
  const password = `${name}'s long passphrase here`;
  const api = client();
  let emailToken: string | undefined;
  if (!opts.inviteToken) {
    const { verificationId } = await api.signupEmail(email);
    emailToken = (await api.signupEmailVerify(verificationId, lastMail(email).match(/^\d{6}$/m)![0])).emailToken;
  }
  const secretKey = generateSecretKey();
  const m = await createAccountMaterial(email, password, secretKey);
  const personal = await newVaultRecord({ name: "Personal", description: "", icon: "personal", color: "#4f7cff" }, "personal", m.keys.publicKey);
  const session = await api.signup({
    account: opts.inviteToken ? undefined : { name: `PK ${run}`, type: opts.type ?? "individual" },
    inviteToken: opts.inviteToken,
    user: { name, email },
    salt: m.salt,
    iterations: m.iterations,
    verifier: m.verifier,
    keyset: m.keyset,
    vault: { id: personal.record.id, encAttrs: personal.record.encAttrs, encVaultKey: personal.record.encVaultKey },
    deviceName: "e2e",
    emailToken,
  });
  api.token = session.token;
  return { api, email, password, secretKey, session, keys: m.keys, id: session.user.id };
}
type User = Awaited<ReturnType<typeof signup>>;

const newKey = (origin = ORIGIN) => {
  const k = new SoftwareSecurityKey(origin);
  k.flags = AUTH_FLAGS.UP | AUTH_FLAGS.UV;
  return k;
};
const proofOf = async (u: User) => (await srpAuthenticate(u.api, u)).proof;
const addPasskey = async (u: User, key: SoftwareSecurityKey, name: string) =>
  registerAccountPasskey(u.api, { proof: await proofOf(u), userId: u.id, symRaw: await rawSymKey(u.keys), name, create: async (o) => splitPrf(await key.create(o)) });
const signIn = (api: ApiClient, key: SoftwareSecurityKey, email?: string) => passkeyLogin(api, async (o) => splitPrf(await key.get(o)), "passkey e2e", email);
const sameKey = async (a: { symKey: CryptoKey }, u: User) => toB64(await rawSymKey(a as never)) === toB64(await rawSymKey(u.keys));

/** A passkey sign-in by hand, to tamper with what's sent. */
async function assertion(api: ApiClient, key: SoftwareSecurityKey, counterStep = 1) {
  const { challengeId, options } = await api.passkeyOptions();
  return { challengeId, options, credential: splitPrf(await key.get(options, counterStep)).credential };
}
const send = (api: ApiClient, a: { challengeId: string; credential: AuthenticationResponseJSON }) => api.passkeySignIn({ challengeId: a.challengeId, credential: a.credential, deviceName: "e2e" });

console.log(`Passkey + Duo e2e against ${BASE}`);

// ───────────────────────────── passkeys ─────────────────────────────

const pat = await signup("pk-pat");
const patKey = newKey();

await step("passkeys: adding one needs a fresh password proof; origin, user verification and single-use challenges are checked", async () => {
  await assert.rejects(pat.api.accountPasskeyOptions(undefined as never), code("proof_required"));
  await assert.rejects(pat.api.accountPasskeyOptions((await srpAuthenticate(pat.api, { ...pat, password: "not it" })).proof), code("bad_credentials"));
  await assert.rejects(client().accountPasskeys(), code("unauthorized"));
  const symRaw = await rawSymKey(pat.keys);
  const tryAdd = async (key: SoftwareSecurityKey) => registerAccountPasskey(pat.api, { proof: await proofOf(pat), userId: pat.id, symRaw, name: "x", create: async (o) => splitPrf(await key.create(o)) });
  await assert.rejects(tryAdd(newKey("https://evil.example")), code("webauthn_invalid"));
  const noUv = newKey();
  noUv.flags = AUTH_FLAGS.UP;
  await assert.rejects(tryAdd(noUv), code("webauthn_invalid"));
  // no challenge without a proof, and a challenge works once
  const { options } = await pat.api.accountPasskeyOptions(await proofOf(pat));
  assert.equal(options.authenticatorSelection.userVerification, "required");
  assert.equal(options.authenticatorSelection.residentKey, "required");
  const made = splitPrf(await newKey().create(options));
  const body = { name: "Once", credential: made.credential, encSymKey: { iv: toB64(new Uint8Array(12)), ct: toB64(new Uint8Array(48)) } };
  // another session of the same person can't finish it
  const other = client();
  await login(other, pat, "second session");
  await assert.rejects(other.addAccountPasskey(body), code("webauthn_expired"));
  const added = await pat.api.addAccountPasskey(body);
  await assert.rejects(pat.api.addAccountPasskey(body), code("webauthn_expired"));
  await pat.api.removeAccountPasskey(added.id);
});

await step("passkeys: an authenticator without PRF is refused with a clear message and nothing is stored", async () => {
  const noPrf = newKey();
  noPrf.prf = false;
  await assert.rejects(addPasskey(pat, noPrf, "No PRF"), (e: Error) => e instanceof PasskeyPrfError && /PRF/.test(e.message));
  assert.deepEqual(await pat.api.accountPasskeys(), []);
});

await step("passkeys: sign in and unlock without email, password or Secret Key; the PRF output never reaches the server", async () => {
  pat.api.sent.length = 0;
  const added = await addPasskey(pat, patKey, "Laptop");
  assert.equal(added.name, "Laptop");
  assert.match(lastMail(pat.email), /passkey.*was added|A passkey was added/i);
  const anon = client();
  let prf = "";
  const r = await passkeyLogin(anon, async (o) => {
    assert.deepEqual(o.allowCredentials, []);
    assert.equal(o.userVerification, "required");
    const c = splitPrf(await patKey.get(o));
    prf = toB64Url(c.prf!);
    return c;
  }, "passkey e2e");
  assert.equal(r.email, pat.email);
  assert.equal(r.session.user.id, pat.id);
  assert.ok(await sameKey(r.keys, pat));
  assert.equal((await anon.me()).user.id, pat.id);
  const everything = [...anon.sent, ...pat.api.sent].join("\n");
  assert.ok(prf.length > 40);
  assert.ok(!everything.includes(prf) && !everything.includes(toB64(fromB64(prf))), "the PRF output isn't sent");
  assert.ok(!everything.includes(toB64(await rawSymKey(pat.keys))), "nor the account key");
  assert.ok((await pat.api.accountPasskeys())[0].lastUsedAt);
  const log = await pat.api.sync(); // the passkey session syncs like any other
  assert.ok(log);
});

await step("passkeys: replayed, forged and unverified assertions are refused", async () => {
  const api = client();
  const a = await assertion(api, patKey);
  await send(api, a);
  await assert.rejects(send(api, a), code("webauthn_expired"), "a challenge works once");
  const fresh = await api.passkeyOptions();
  await assert.rejects(send(api, { challengeId: fresh.challengeId, credential: a.credential }), code("passkey_invalid"), "an old assertion doesn't answer a new challenge");
  patKey.origin = "https://evil.example";
  await assert.rejects(send(api, await assertion(api, patKey)), code("passkey_invalid"));
  patKey.origin = ORIGIN;
  patKey.flags = AUTH_FLAGS.UP;
  await assert.rejects(send(api, await assertion(api, patKey)), code("passkey_invalid"), "no user verification");
  patKey.flags = AUTH_FLAGS.UP | AUTH_FLAGS.UV;
  const h = await assertion(api, patKey);
  await assert.rejects(send(api, { ...h, credential: { ...h.credential, response: { ...h.credential.response, userHandle: toB64Url(new Uint8Array(16)) } } }), code("passkey_invalid"));
  const n = await assertion(api, patKey);
  await assert.rejects(send(api, { ...n, credential: { ...n.credential, response: { ...n.credential.response, userHandle: null } } }), code("passkey_invalid"));
  const u = await assertion(api, patKey);
  await assert.rejects(send(api, { ...u, credential: { ...u.credential, id: toB64Url(new Uint8Array(32)), rawId: toB64Url(new Uint8Array(32)) } }), code("passkey_unknown"));
  // a signature from another authenticator for the same credential id
  const s = await assertion(api, patKey);
  const sig = fromB64(s.credential.response.signature);
  sig[sig.length - 1] ^= 1;
  await assert.rejects(send(api, { ...s, credential: { ...s.credential, response: { ...s.credential.response, signature: toB64Url(sig) } } }), code("passkey_invalid"));
});

await step("passkeys: a counter that doesn't increase (cloned authenticator) is refused, logged and emailed", async () => {
  const api = client();
  await send(api, await assertion(api, patKey)); // the server now has the authenticator's latest count
  await assert.rejects(send(api, await assertion(api, patKey, 0)), code("passkey_invalid"));
  assert.match(lastMail(pat.email), /passkey.*may have been copied/i);
});

await step("passkeys: unlocking a chosen account refuses someone else's passkey; rename and remove", async () => {
  const quinn = await signup("pk-quinn");
  await assert.rejects(signIn(client(), patKey, quinn.email), code("passkey_other_account"));
  assert.equal((await signIn(client(), patKey, pat.email)).email, pat.email);
  const [k] = await pat.api.accountPasskeys();
  await assert.rejects(quinn.api.renameAccountPasskey(k.id, "mine now"), code("not_found"));
  await assert.rejects(quinn.api.removeAccountPasskey(k.id), code("not_found"));
  assert.equal((await pat.api.renameAccountPasskey(k.id, "Work laptop")).name, "Work laptop");
});

await step("passkeys: still work after a password change and a new Secret Key (the account key doesn't change), and the emails say so", async () => {
  const a = await srpAuthenticate(pat.api, pat);
  const next = "a different long passphrase";
  const m = await passwordMaterial(pat.email, next, pat.secretKey);
  await pat.api.changePassword({ proof: a.proof, salt: m.salt, iterations: m.iterations, verifier: m.verifier, encSymKey: await rewrapSymKey(a.encKey, m.encKey, (await pat.api.me()).keyset) });
  pat.password = next;
  assert.match(lastMail(pat.email), /Work laptop/);
  assert.ok(await sameKey((await signIn(client(), patKey)).keys, pat));
  const b = await srpAuthenticate(pat.api, pat);
  const secretKey = generateSecretKey();
  const f = await passwordMaterial(pat.email, pat.password, secretKey);
  await pat.api.regenerateSecretKey({ proof: b.proof, salt: f.salt, iterations: f.iterations, verifier: f.verifier, encSymKey: await rewrapSymKey(b.encKey, f.encKey, (await pat.api.me()).keyset) });
  pat.secretKey = secretKey;
  assert.match(lastMail(pat.email), /Work laptop/);
  assert.ok(await sameKey((await signIn(client(), patKey)).keys, pat));
});

await step("passkeys count as two factors: no authenticator-app prompt, but the require-two-factor policy still applies", async () => {
  const setup = await pat.api.mfaSetup();
  await pat.api.mfaEnable((await totp(parseOtp(setup.uri)!)).code);
  await assert.rejects(login(client(), pat, "pw"), (e: Error) => e instanceof MfaRequiredError);
  assert.equal((await signIn(client(), patKey)).session.user.id, pat.id);
});

await step("passkeys: Travel Mode — no new passkey while it's on, and a passkey sign-in alone can't turn it off", async () => {
  await pat.api.updateMe({ travelMode: true });
  await assert.rejects(addPasskey(pat, newKey(), "On the road"), code("travel_mode"));
  const api = client();
  await signIn(api, patKey);
  await assert.rejects(api.updateMe({ travelMode: false }), code("proof_required"));
  assert.equal((await api.sync()).travelMode, true);
});

await step("passkeys: a recovery-code recovery removes them", async () => {
  const rae = await signup("pk-rae");
  const raeKey = newKey();
  await addPasskey(rae, raeKey, "Phone");
  const { code: rc, setup } = await createRecoveryCode(rae.keys.symKey);
  await rae.api.setRecoveryCode({ proof: await proofOf(rae), delayHours: 0, ...setup });
  dbRun("UPDATE users SET last_auth_at = ? WHERE email = ?", Date.now() - 2 * 3600_000, rae.email);
  const keys = await deriveRecoveryCodeKeys(await parseRecoveryCode(rc));
  const anon = client();
  const start = await anon.recoveryCodeStart({ email: rae.email, codeId: keys.id });
  const p = await srpClientProof(keys.authKey, start.B);
  const v = await anon.recoveryCodeVerify({ attemptId: start.attemptId, emailCode: lastMail(rae.email).match(/^\d{6}$/m)![0], A: p.A, M1: p.M1 });
  assert.ok("ready" in v);
  const secretKey = generateSecretKey();
  const m = await passwordMaterial(rae.email, rae.password, secretKey);
  await anon.recoveryCodeComplete({ attemptId: start.attemptId, token: v.token, salt: m.salt, iterations: m.iterations, verifier: m.verifier, encSymKey: await encryptBytes(m.encKey, await openRecoveryCodeSymKey(keys, v.encSymKey), "OPW-SYM-KEY"), deviceName: "e2e" });
  await assert.rejects(signIn(client(), raeKey), code("passkey_unknown"));
});

// ───────────────────────────── passkeys in a team ─────────────────────────────

const boss = await signup("pk-boss", { type: "business" });
const recovery = await createSharedKeypair(RECOVERY_AAD);
await boss.api.putRecoveryKeys({ publicKey: recovery.publicKeyJwk, encPrivateKey: recovery.encPrivateKey, keys: [{ userId: boss.id, encKey: await wrapVaultKey(recovery.holderKey, boss.keys.publicKey) }] });
const invited = async (name: string) => {
  const inv = await boss.api.invite({ email: `${name}-${run}@example.com`, role: "member" });
  return signup(name, { inviteToken: inv.token });
};
const memberId = async (u: User) => (await boss.api.adminMembers()).find((m) => m.email === u.email)!.id;
const mel = await invited("pk-mel");
const melKey = newKey();
await addPasskey(mel, melKey, "Mel's key");
// only confirmed members can be suspended (confirmation itself is covered by api.e2e.ts)
dbRun("UPDATE users SET state = 'active' WHERE id = ?", mel.id);

await step("passkeys: suspended members can't use them, reactivated ones can, removed members' are gone", async () => {
  const id = await memberId(mel);
  await boss.api.updateMember(id, { state: "suspended" });
  await assert.rejects(signIn(client(), melKey), code("suspended"));
  await boss.api.updateMember(id, { state: "active" });
  assert.equal((await signIn(client(), melKey)).email, mel.email);
  const gone = await invited("pk-gone");
  const goneKey = newKey();
  await addPasskey(gone, goneKey, "Gone");
  await boss.api.removeMember(await memberId(gone));
  await assert.rejects(signIn(client(), goneKey), code("passkey_unknown"));
});

await step("passkeys: only administrators set the policy; turned off, they can't be added or used (but can be removed)", async () => {
  await assert.rejects(mel.api.updatePolicies({ passkeySignIn: true }), (e: ApiError) => e.status === 401 || e.status === 403);
  const melSession = client();
  await login(melSession, mel, "mel");
  mel.api.token = melSession.token;
  assert.equal((await boss.api.updatePolicies({ passkeySignIn: false })).passkeySignIn, false);
  await assert.rejects(signIn(client(), melKey), code("passkeys_disabled"));
  await assert.rejects(addPasskey(mel, newKey(), "Second"), code("passkeys_disabled"));
  assert.equal((await mel.api.accountPasskeys()).length, 1);
  await boss.api.updatePolicies({ passkeySignIn: true });
  assert.equal((await signIn(client(), melKey)).email, mel.email);
});

await step("passkeys: with single sign-on enforced only owners may; single sign-on accounts never", async () => {
  const bossKey = newKey();
  await addPasskey(boss, bossKey, "Boss");
  await boss.api.updateSso({ enabled: true, issuer: "https://idp.example.com", clientId: "x", enforce: true });
  await assert.rejects(signIn(client(), melKey), code("sso_required"));
  await assert.rejects(addPasskey(mel, newKey(), "Second"), code("sso_required"));
  assert.equal((await signIn(client(), bossKey)).email, boss.email);
  await boss.api.updateSso({ enabled: false, enforce: false });
  dbRun("UPDATE users SET auth_method = 'sso' WHERE id = ?", mel.id);
  await assert.rejects(signIn(client(), melKey), code("sso"));
  dbRun("UPDATE users SET auth_method = 'password' WHERE id = ?", mel.id);
});

await step("passkeys: an administrator's account recovery (new keys) removes them", async () => {
  const { link } = await boss.api.startMemberRecovery(await memberId(mel));
  // signing in with the passkey while the recovery waits shows the person still has their keys: it's cancelled
  await signIn(client(), melKey);
  assert.ok(mailsTo(mel.email).some((m) => /recovery.*was cancelled/i.test(m)));
  await assert.rejects(client().recoveryInfo(new URL(link).searchParams.get("token")!), (e: ApiError) => e.status === 404);
  dbRun("UPDATE users SET recovery_cancelled_at = NULL WHERE id = ?", mel.id);
  const again = await boss.api.startMemberRecovery(await memberId(mel));
  const m = await createAccountMaterial(mel.email, "brand new recovered password", generateSecretKey());
  await client().recoverySubmit({ token: new URL(again.link).searchParams.get("token")!, salt: m.salt, iterations: m.iterations, verifier: m.verifier, keyset: m.keyset });
  await assert.rejects(signIn(client(), melKey), code("passkey_unknown"));
});

// ───────────────────────────── Duo ─────────────────────────────

const duo = await startDuoMock();
const owner = await signup("duo-owner", { type: "business" });
let duoAvailable = true;
try {
  await owner.api.updateDuoConfig({ apiHost: duo.url, clientId: DUO_CLIENT_ID, clientSecret: DUO_CLIENT_SECRET });
} catch (e) {
  if (!(e instanceof ApiError) || e.code !== "invalid") throw e;
  duoAvailable = false;
  console.log("  - Duo steps skipped: start the server with OPENPASSWORD_TEST_DUO_ALLOW_HTTP=1");
}

/** Signs in with the password up to the second factor. */
async function toSecondFactor(u: User, api = client()) {
  const e = (await login(api, u, "duo e2e").catch((x) => x)) as MfaRequiredError;
  assert.ok(e instanceof MfaRequiredError, String(e));
  return { api, e };
}

if (duoAvailable) {
  const inv = await owner.api.invite({ email: `duo-dee-${run}@example.com`, role: "member" });
  const dee = await signup("duo-dee", { inviteToken: inv.token });
  const setup = await dee.api.mfaSetup();
  const deeCodes = (await dee.api.mfaEnable((await totp(parseOtp(setup.uri)!)).code)).recoveryCodes;
  const deeKey = newKey();
  await addPasskey(dee, deeKey, "Dee's key");

  await step("Duo settings: owners only, real API hostnames only, secret sealed and never returned, health check before turning on", async () => {
    await assert.rejects(dee.api.duoConfig(), (e: ApiError) => e.status === 403);
    await assert.rejects(dee.api.updateDuoConfig({ enabled: false }), (e: ApiError) => e.status === 403);
    for (const host of ["evil.example.com", "api-abc123.duosecurity.com.evil.com", "http://169.254.169.254:80", "http://api-abc123.duosecurity.com"]) {
      await assert.rejects(owner.api.updateDuoConfig({ apiHost: host }), code("invalid"), host);
    }
    await assert.rejects(owner.api.updateDuoConfig({ enabled: true, clientSecret: "x".repeat(40) }), code("duo_unavailable"), "wrong secret");
    const view = await owner.api.duoConfig();
    assert.equal(view.enabled, false);
    assert.equal(view.hasClientSecret, true);
    assert.equal(JSON.stringify(view).includes(DUO_CLIENT_SECRET), false);
    assert.equal(view.redirectUri, `${BASE}/api/auth/duo/callback`);
    assert.equal((await owner.api.testDuo()).ok, true);
    assert.equal((await owner.api.updateDuoConfig({ enabled: true })).enabled, true);
    const db = new DatabaseSync(path.join(DATA, "openpassword.db"), { readOnly: true });
    assert.ok(!String((db.prepare("SELECT group_concat(duo) d FROM accounts").get() as { d: string }).d).includes(DUO_CLIENT_SECRET));
    db.close();
  });

  await step("Duo sign-in: only Duo counts; 409 duo_pending until the prompt is finished; single use", async () => {
    duo.state.problems.length = 0; // the wrong-secret check above
    const { api, e } = await toSecondFactor(dee);
    assert.deepEqual(e.methods, { totp: false, securityKeys: 0, duo: true });
    await assert.rejects(e.complete({ code: (await totp(parseOtp(setup.uri)!, Date.now() + 30_000)).code }), code("bad_code"), "an app code doesn't replace Duo");
    await assert.rejects(e.complete({ recoveryCode: deeCodes[0] }), code("bad_code"), "nor a recovery code");
    const { url, duoTx } = await api.duoStart(e.mfaToken);
    const request = new URL(url);
    assert.equal(request.origin, duo.url);
    assert.equal(request.pathname, "/oauth/v1/authorize");
    // polling doesn't use up the challenge's attempts or its rate limit
    for (let i = 0; i < 15; i++) await assert.rejects(e.complete({ duo: duoTx }), code("duo_pending"));
    const done = await completeDuoPrompt(url);
    assert.equal(done.result, "allow");
    assert.equal((await e.complete({ duo: duoTx })).session.user.email, dee.email);
    const replay = await fetch(done.callback, { redirect: "manual" });
    assert.match(replay.headers.get("location")!, /result=expired/);
    const again = await toSecondFactor(dee);
    await assert.rejects(again.e.complete({ duo: duoTx }), code("bad_code"), "a finished prompt works once");
    assert.deepEqual(duo.state.problems, []);
  });

  await step("Duo: denial, another username, a forged id_token, another person's prompt and unknown states are refused", async () => {
    for (const mode of ["deny", "other-user", "bad-signature"] as const) {
      duo.state.mode = mode;
      const { api, e } = await toSecondFactor(dee);
      const { url, duoTx } = await api.duoStart(e.mfaToken);
      assert.equal((await completeDuoPrompt(url)).result, "deny", mode);
      await assert.rejects(e.complete({ duo: duoTx }), code("bad_code"), mode);
    }
    duo.state.mode = "allow";
    const theirs = await toSecondFactor(owner);
    const started = await theirs.api.duoStart(theirs.e.mfaToken);
    await completeDuoPrompt(started.url);
    const mine = await toSecondFactor(dee);
    await assert.rejects(mine.e.complete({ duo: started.duoTx }), code("bad_code"));
    const cb = await fetch(`${BASE}/api/auth/duo/callback?state=${"z".repeat(43)}&duo_code=nope`, { redirect: "manual" });
    assert.match(cb.headers.get("location")!, /result=expired/);
    await assert.rejects(client().duoStart("not-a-token"), code("mfa_expired"));
  });

  await step("Duo unreachable: sign-in fails closed", async () => {
    const { api, e } = await toSecondFactor(dee);
    duo.state.mode = "down";
    await assert.rejects(api.duoStart(e.mfaToken), code("duo_unavailable"));
    duo.state.mode = "allow";
  });

  await step("Duo applies to passkey sign-in too", async () => {
    const api = client();
    const e = (await signIn(api, deeKey).catch((x) => x)) as PasskeyMfaRequiredError;
    assert.ok(e instanceof PasskeyMfaRequiredError, String(e));
    assert.equal(e.methods.duo, true);
    const { url, duoTx } = await api.duoStart(e.mfaToken);
    await assert.rejects(e.complete({ duo: duoTx }), code("duo_pending"));
    await completeDuoPrompt(url);
    const r = await e.complete({ duo: duoTx });
    assert.equal(r.session.user.email, dee.email);
    assert.ok(await sameKey(r.keys, dee));
  });

  await step("Duo: turning Travel Mode off needs the password proof and a Duo prompt", async () => {
    // in team accounts owners and administrators are the ones who change their own Travel Mode
    const { api, e } = await toSecondFactor(owner);
    const s = await api.duoStart(e.mfaToken);
    await completeDuoPrompt(s.url);
    await e.complete({ duo: s.duoTx });
    await api.updateMe({ travelMode: true });
    const proof = async () => (await srpAuthenticate(api, owner)).proof;
    await assert.rejects(api.updateMe({ travelMode: false, proof: await proof() }), code("mfa_required"));
    const c = await api.duoConfirmStart();
    assert.equal((await api.duoConfirmStatus(c.duoTx)).status, "pending");
    await assert.rejects(api.updateMe({ travelMode: false, proof: await proof(), duo: c.duoTx }), code("duo_pending"));
    await completeDuoPrompt(c.url);
    assert.equal((await api.duoConfirmStatus(c.duoTx)).status, "allow");
    assert.equal((await api.updateMe({ travelMode: false, proof: await proof(), duo: c.duoTx })).travelMode, false);
  });

  await step("Duo satisfies the require-two-factor policy; recovery with a recovery code asks for Duo", async () => {
    await owner.api.updatePolicies({ requireTwoFactor: true });
    const nia = await (async () => {
      const i = await owner.api.invite({ email: `duo-nia-${run}@example.com`, role: "member" });
      return signup("duo-nia", { inviteToken: i.token });
    })();
    assert.equal((await nia.api.me()).mfaSetupRequired, false);
    assert.equal((await nia.api.me()).mfa?.duo, true);
    await owner.api.updatePolicies({ requireTwoFactor: false });

    // individual account with Duo, recovering with a recovery code
    const sol = await signup("duo-sol");
    await sol.api.updateDuoConfig({ enabled: true, apiHost: duo.url, clientId: DUO_CLIENT_ID, clientSecret: DUO_CLIENT_SECRET });
    const { code: rc, setup: rcSetup } = await createRecoveryCode(sol.keys.symKey);
    await sol.api.setRecoveryCode({ proof: await proofOf(sol), delayHours: 0, ...rcSetup });
    dbRun("UPDATE users SET last_auth_at = ? WHERE email = ?", Date.now() - 2 * 3600_000, sol.email);
    const keys = await deriveRecoveryCodeKeys(await parseRecoveryCode(rc));
    const anon = client();
    const start = await anon.recoveryCodeStart({ email: sol.email, codeId: keys.id });
    const p = await srpClientProof(keys.authKey, start.B);
    const v = await anon.recoveryCodeVerify({ attemptId: start.attemptId, emailCode: lastMail(sol.email).match(/^\d{6}$/m)![0], A: p.A, M1: p.M1 });
    assert.ok("mfaRequired" in v);
    assert.equal(v.methods.duo, true);
    const s = await anon.duoStart(v.mfaToken);
    await assert.rejects(anon.recoveryCodeMfa({ attemptId: start.attemptId, mfaToken: v.mfaToken, duo: s.duoTx }), code("duo_pending"));
    await completeDuoPrompt(s.url);
    assert.equal((await anon.recoveryCodeMfa({ attemptId: start.attemptId, mfaToken: v.mfaToken, duo: s.duoTx })).ready, true);
  });

  await step("Duo turned off: the person's own second factors apply again; the change is logged", async () => {
    await owner.api.updateDuoConfig({ enabled: false });
    const { e } = await toSecondFactor(dee);
    assert.deepEqual(e.methods, { totp: true, securityKeys: 0 });
    assert.ok((await owner.api.activity({ limit: 100 })).some((a) => a.action === "duo.update"));
    assert.equal((await signIn(client(), deeKey)).email, dee.email);
  });
}

await duo.close();
console.log(`\n${passed} passkey/Duo steps passed`);
