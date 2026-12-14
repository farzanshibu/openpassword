/**
 * Emergency access, starting over and password reset with a passkey, against a running server (no SMTP_URL, default
 * ACCOUNT_RESET_DELAY_HOURS), including the abuse cases. Time passing is simulated in the database.
 *
 *   node --experimental-strip-types --no-warnings tests/recovery.e2e.ts http://localhost:3000 path/to/.data
 */
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";
import { fileURLToPath } from "node:url";
import {
  ApiClient,
  ApiError,
  KeyRing,
  MfaRequiredError,
  createRecoveryCode,
  deriveRecoveryCodeKeys,
  openRecoveryCodeSymKey,
  parseRecoveryCode,
  applySync,
  createAccountMaterial,
  decryptFile,
  decryptItem,
  encryptBytes,
  encryptFile,
  encryptItem,
  exportAesKey,
  fileDigest,
  generateSecretKey,
  importPublicKey,
  login,
  newItem,
  newVaultRecord,
  parseOtp,
  passkeyLogin,
  passwordMaterial,
  rawSymKey,
  registerAccountPasskey,
  splitPrf,
  srpAuthenticate,
  totp,
  unlockKeysetWithSymKey,
  unwrapVaultKey,
  wrapVaultKey,
  type ItemRecord,
  type UnlockedKeyset,
} from "../../../packages/core/src/index.ts";
import { SoftwareSecurityKey } from "../../../packages/core/src/webauthn-soft.ts";
import { AUTH_FLAGS } from "../../../packages/core/src/passkey.ts";
import { canonicalKey, type EmergencyData, type EmergencyGrantInfo, type EmergencyList, type RecoveryOverview, type ResetStatus } from "../src/lib/recovery-types.ts";
import crypto from "node:crypto";

const BASE = process.argv[2] ?? "http://localhost:3000";
const DATA = process.argv[3] ?? path.join(process.cwd(), ".data");
const run = Date.now().toString(36);
const PERSONAL = { name: "Personal", description: "", icon: "personal" as const, color: "#4f7cff" };
const HOUR = 3600_000;
let passed = 0;
const step = async (name: string, fn: () => Promise<void>) => {
  await fn();
  passed++;
  console.log(`  ✓ ${name}`);
};

let ipSeq = Math.floor(Math.random() * 60_000);
/** Each client gets its own address, so per-IP limits don't trip over a long run. */
function client(token: string | null = null) {
  const n = ipSeq++;
  const ip = `10.${(n >> 8) & 255}.${n & 255}.7`;
  return new ApiClient({
    baseUrl: BASE,
    token,
    fetch: (input, init = {}) => {
      const h = new Headers(init.headers);
      h.set("x-forwarded-for", ip);
      return fetch(input, { ...init, headers: h });
    },
  });
}

async function call<T = unknown>(token: string | null, method: string, p: string, body?: unknown): Promise<T> {
  const res = await fetch(BASE + p, {
    method,
    headers: {
      "x-opw-client": "1",
      "x-forwarded-for": `10.9.${ipSeq++ % 250}.1`,
      ...(token ? { authorization: `Bearer ${token}` } : {}),
      ...(body !== undefined ? { "content-type": "application/json" } : {}),
    },
    body: body !== undefined ? JSON.stringify(body) : undefined,
  });
  if (!res.ok) {
    const d = (await res.json().catch(() => ({}))) as { code?: string; error?: string };
    throw new ApiError(res.status, d.code ?? "error", d.error ?? res.statusText, d);
  }
  return (res.status === 204 ? undefined : await res.json()) as T;
}

const fails = (p: Promise<unknown>, codeOrStatus: string | number) =>
  assert.rejects(p, (e: unknown) => {
    assert.ok(e instanceof ApiError, String(e));
    assert.equal(typeof codeOrStatus === "number" ? e.status : e.code, codeOrStatus, e.message);
    return true;
  });

function db<T>(fn: (d: DatabaseSync) => T): T {
  const d = new DatabaseSync(path.join(DATA, "openpassword.db"), { timeout: 5000 });
  try {
    return fn(d);
  } finally {
    d.close();
  }
}
const sql = (q: string, ...p: (string | number | null)[]) => db((d) => d.prepare(q).run(...p));
const rows = (q: string, ...p: (string | number | null)[]) => db((d) => d.prepare(q).all(...p) as Record<string, string | number | null>[]);

function mailsTo(to: string): string[] {
  const dir = path.join(DATA, "outbox");
  if (!fs.existsSync(dir)) return [];
  return fs.readdirSync(dir).filter((f) => f.endsWith(`-${to.replace(/[^a-z0-9@.]/gi, "_")}.eml`)).sort().map((f) => fs.readFileSync(path.join(dir, f), "utf8"));
}
const lastMail = (to: string) => mailsTo(to).at(-1) ?? "";
const mailWith = (to: string, re: RegExp) => {
  const m = [...mailsTo(to)].reverse().map((t) => t.match(re)).find(Boolean);
  assert.ok(m, `an email to ${to} matching ${re}`);
  return m;
};

interface Person {
  api: ApiClient;
  email: string;
  password: string;
  secretKey: string;
  keys: UnlockedKeyset;
  id: string;
  accountId: string;
  vaultId: string;
  token: string;
}

async function signup(name: string, o: { type?: "individual" | "family" | "business"; inviteToken?: string } = {}): Promise<Person> {
  const email = `${name}-${run}@example.com`;
  const password = `${name} has a long passphrase`;
  const api = client();
  let emailToken: string | undefined;
  if (!o.inviteToken) {
    const { verificationId } = await api.signupEmail(email);
    emailToken = (await api.signupEmailVerify(verificationId, mailWith(email, /^\d{6}$/m)[0])).emailToken;
  }
  const secretKey = generateSecretKey();
  const m = await createAccountMaterial(email, password, secretKey);
  const personal = await newVaultRecord(PERSONAL, "personal", m.keys.publicKey);
  const s = await api.signup({
    account: o.inviteToken ? undefined : { name: `${name} ${run}`, type: o.type ?? "individual" },
    inviteToken: o.inviteToken,
    user: { name, email },
    salt: m.salt,
    iterations: m.iterations,
    verifier: m.verifier,
    keyset: m.keyset,
    vault: { id: personal.record.id, encAttrs: personal.record.encAttrs, encVaultKey: personal.record.encVaultKey },
    deviceName: "recovery e2e",
    emailToken,
  });
  api.token = s.token;
  return { api, email, password, secretKey, keys: m.keys, id: s.user.id, accountId: s.account.id, vaultId: personal.record.id, token: s.token };
}

/** Invite into `owner`'s account and sign up; the owner confirms. */
async function member(owner: Person, name: string): Promise<Person> {
  const email = `${name}-${run}@example.com`;
  const inv = (await owner.api.invite({ email, role: "member" })) as unknown as { token: string };
  const p = await signup(name, { inviteToken: inv.token });
  await owner.api.confirmMember(p.id, []);
  return p;
}

async function signIn(p: { email: string; password: string; secretKey: string }) {
  const api = client();
  const r = await login(api, p, "recovery e2e");
  api.token = r.session.token;
  return { api, ...r };
}

async function addItem(p: Person, title: string, value: string) {
  const ring = new KeyRing(p.keys);
  const st = await applySync(ring, await p.api.sync(), {}, true);
  const vault = st.vaults.find((v) => v.id === p.vaultId)!;
  const item = newItem("LOGIN", vault.id, p.id);
  item.title = title;
  item.sections[0].fields[1].value = value;
  const key = ring.vaultKeys.get(vault.id)!;
  await p.api.putItem(item.id, { vaultId: vault.id, ...(await encryptItem(key, item)), baseVersion: 0 });
  return { item, key };
}

const emergency = (p: Person) => call<EmergencyList>(p.token, "GET", "/api/me/emergency");
const overview = (p: Person) => call<RecoveryOverview>(p.token, "GET", "/api/me/recovery");
const act = <T = EmergencyGrantInfo>(p: Person, id: string, action: string, body: Record<string, unknown> = {}) => call<T>(p.token, "POST", `/api/me/emergency/${id}`, { action, ...body });
const invite = (p: Person, email: string, access = "view", waitHours = 24) => call<EmergencyGrantInfo>(p.token, "POST", "/api/me/emergency", { email, access, waitHours });
const proof = async (p: Person) => (await srpAuthenticate(p.api, p)).proof;
const keyHash = (jwk: unknown) => crypto.createHash("sha256").update(canonicalKey(jwk)).digest("hex");
const wrapFor = async (grantor: Person, contact: Person) => wrapVaultKey(grantor.keys.symKey, await importPublicKey(contact.keys.publicKeyJwk));
const confirm = async (grantor: Person, contact: Person, id: string) =>
  act(grantor, id, "confirm", { proof: await proof(grantor), encKey: await wrapFor(grantor, contact), contactKey: keyHash(contact.keys.publicKeyJwk) });
const waitOver = (id: string) => sql("UPDATE emergency_grants SET available_at = ? WHERE id = ?", Date.now() - 1000, id);

/** invite → accept → confirm */
async function setUp(grantor: Person, contact: Person, access: "view" | "takeover") {
  const g = await invite(grantor, contact.email, access);
  await act(contact, g.id, "accept");
  await confirm(grantor, contact, g.id);
  return g.id;
}

async function openAs(contact: Person, id: string) {
  const data = await act<EmergencyData>(contact, id, "access");
  const symRaw = await exportAesKey(await unwrapVaultKey(data.encKey, contact.keys.privateKey));
  const ring = new KeyRing(await unlockKeysetWithSymKey(symRaw, data.keyset));
  const titles: string[] = [];
  for (const r of data.items) {
    const v = data.vaults.find((x) => x.id === r.vaultId)!;
    titles.push((await decryptItem(await ring.vaultKey(v), r as unknown as ItemRecord)).title);
  }
  return { data, symRaw, titles };
}

console.log(`Recovery e2e against ${BASE}`);
const alice = await signup("alice");
const bob = await signup("bob");
const mallory = await signup("mallory");
const secret = await addItem(alice, "Alice's bank", "bank password");

await step("overview: a new account has no second way back in", async () => {
  const o = await overview(alice);
  assert.equal(o.backedUp, false);
  assert.equal(o.recoveryCode.available, true);
  assert.equal(o.contacts.ready, 0);
});

await step("testing a recovery code: only the owner's current code opens their account key", async () => {
  const sam = await signup("sam");
  const { code, setup } = await createRecoveryCode(sam.keys.symKey);
  await sam.api.setRecoveryCode({ proof: await proof(sam), delayHours: 0, ...setup });
  assert.equal((await overview(sam)).backedUp, true);
  const mine = await deriveRecoveryCodeKeys(await parseRecoveryCode(code));
  const check = (p: Person, codeId: string) => call<{ ok: boolean; encSymKey?: { iv: string; ct: string } }>(p.token, "POST", "/api/me/recovery/check-code", { codeId });
  const r = await check(sam, mine.id);
  assert.equal(r.ok, true);
  assert.deepEqual(await openRecoveryCodeSymKey(mine, r.encSymKey!), await rawSymKey(sam.keys));
  assert.deepEqual(await check(mallory, mine.id), { ok: false }); // someone else's session learns nothing
  assert.deepEqual(await check(sam, "wrong"), { ok: false });
});

let grant = "";
await step("inviting says nothing about who has an account; only the invited person can accept", async () => {
  const known = await invite(alice, bob.email, "takeover");
  const unknown = await invite(alice, `nobody-${run}@example.com`, "takeover");
  for (const g of [known, unknown]) {
    assert.equal(g.state, "invited");
    assert.equal(g.person.name, null);
    assert.equal(g.publicKey, null);
  }
  grant = known.id;
  await fails(act(mallory, grant, "accept"), 404);
  await fails(act(bob, grant, "request"), "state");
  await act(bob, grant, "accept");
  await fails(invite(alice, bob.email), "exists");
  await fails(invite(alice, alice.email), "invalid");
  await fails(invite(alice, mallory.email, "view", 0), "invalid");
});

await step("nothing is released before the grantor confirms with their password and the right key", async () => {
  await fails(act(bob, grant, "request"), "state");
  await fails(act(bob, grant, "access"), "not_requested");
  const encKey = await wrapFor(alice, bob);
  await fails(act(alice, grant, "confirm", { encKey, contactKey: keyHash(bob.keys.publicKeyJwk) }), "proof_required");
  await fails(act(alice, grant, "confirm", { proof: await proof(alice), encKey, contactKey: keyHash(mallory.keys.publicKeyJwk) }), "key_changed");
  await fails(act(bob, grant, "confirm", { encKey, contactKey: keyHash(bob.keys.publicKeyJwk) }), 404);
  assert.equal((await confirm(alice, bob, grant)).state, "active");
  assert.equal((await overview(alice)).backedUp, true);
});

await step("early release is refused; the grantor is told and can reject from the email", async () => {
  await fails(act(bob, grant, "access"), "not_requested");
  const g = await act(bob, grant, "request");
  assert.ok(g.availableAt! - g.requestedAt! === 24 * HOUR);
  await fails(act(bob, grant, "access"), "too_early");
  await fails(act(bob, grant, "takeover", { salt: "x", iterations: 1, verifier: "x", encSymKey: {} }), "too_early");
  await fails(act(bob, grant, "approve", {}), 404); // only the grantor approves
  await fails(act(mallory, grant, "access"), 404);
  await fails(act(mallory, grant, "reject"), 404);
  assert.equal((await overview(alice)).requests.length, 1);
  const [, id, token] = mailWith(alice.email, /\/recover\/emergency#([^.\s]+)\.(\S+)/);
  await fails(call(null, "POST", "/api/auth/emergency-reject", { id, token: token.slice(0, -2) + "xx" }), 404);
  await call(null, "POST", "/api/auth/emergency-reject", { id, token });
  await fails(call(null, "POST", "/api/auth/emergency-reject", { id, token }), 404);
  waitOver(grant);
  await fails(act(bob, grant, "access"), "not_requested");
  assert.match(lastMail(bob.email), /rejected your request/);
  await fails(act(bob, grant, "request"), "recently_rejected");
  sql("UPDATE emergency_grants SET rejected_at = NULL WHERE id = ?", grant);
});

await step("after the wait the contact reads the items, with the key wrapped to them alone; the grantor hears of it", async () => {
  await act(bob, grant, "request");
  waitOver(grant);
  const { data, titles } = await openAs(bob, grant);
  assert.deepEqual(titles, ["Alice's bank"]);
  await assert.rejects(unwrapVaultKey(data.encKey, mallory.keys.privateKey));
  assert.match(mailsTo(alice.email).join("\n"), /received the key to your account/);
});

await step("approving early needs the grantor's password; revoking ends access", async () => {
  await act(alice, grant, "reject");
  sql("UPDATE emergency_grants SET rejected_at = NULL WHERE id = ?", grant);
  await act(bob, grant, "request");
  await fails(act(alice, grant, "approve"), "proof_required");
  await act(alice, grant, "approve", { proof: await proof(alice) });
  await openAs(bob, grant);
  await call(alice.token, "DELETE", `/api/me/emergency/${grant}`);
  await fails(act(bob, grant, "access"), 404);
});

await step("attachments of released vaults only", async () => {
  const bytes = new TextEncoder().encode("a scanned will");
  const up = await alice.api.uploadFile(alice.vaultId, await encryptFile(secret.key, bytes), secret.item.id);
  const other = await mallory.api.uploadFile(mallory.vaultId, new Uint8Array(64));
  const id = await setUp(alice, bob, "view");
  const file = (f: string) => fetch(`${BASE}/api/me/emergency/${id}/files/${f}`, { headers: { authorization: `Bearer ${bob.token}` } });
  assert.equal((await file(up.id)).status, 403);
  await act(bob, id, "request");
  assert.equal((await file(up.id)).status, 403);
  waitOver(id);
  const res = await file(up.id);
  assert.equal(res.status, 200);
  assert.deepEqual(await decryptFile(secret.key, new Uint8Array(await res.arrayBuffer()), { sha256: await fileDigest(bytes) }), bytes);
  assert.equal((await file(other.id)).status, 404);
  grant = id;
});

await step("view access can't take over; changed keys make a grant unusable until it's confirmed again", async () => {
  await fails(act(bob, grant, "takeover", { salt: "x", iterations: 1, verifier: "x", encSymKey: {} }), "view_only");
  sql("UPDATE emergency_grants SET contact_key = 'old' WHERE id = ?", grant);
  await fails(act(bob, grant, "access"), "stale");
  assert.equal((await emergency(alice)).contacts.find((c) => c.id === grant)!.stale, true);
  await confirm(alice, bob, grant);
  await fails(act(bob, grant, "access"), "not_requested");
});

await step("Travel Mode: no new contacts or early approval, and only travel-safe vaults are released", async () => {
  await act(bob, grant, "request");
  await alice.api.updateMe({ travelMode: true });
  await fails(invite(alice, mallory.email), "travel_mode");
  await fails(act(alice, grant, "approve", { proof: await proof(alice) }), "travel_mode");
  waitOver(grant);
  const { data } = await openAs(bob, grant);
  assert.equal(data.travelMode, true);
  assert.equal(data.items.length, 0);
  sql("UPDATE users SET travel_mode = 0 WHERE id = ?", alice.id);
});

await step("the administrator policy turns it off", async () => {
  await alice.api.updatePolicies({ emergencyAccess: false });
  await fails(act(bob, grant, "access"), "not_allowed");
  await fails(invite(alice, mallory.email), "emergency_disabled");
  await alice.api.updatePolicies({ emergencyAccess: true });
  await act(bob, grant, "access");
});

await step("team accounts: teammates only, view only; a suspended contact gets nothing", async () => {
  const boss = await signup("boss", { type: "business" });
  const erin = await member(boss, "erin");
  await fails(invite(boss, mallory.email), "outside_account");
  await fails(invite(boss, erin.email, "takeover"), "takeover_not_allowed");
  const id = await setUp(boss, erin, "view");
  await act(erin, id, "request");
  waitOver(id);
  await act(erin, id, "access");
  await boss.api.updateMember(erin.id, { state: "suspended" });
  await fails(act(erin, id, "access"), 401);
  assert.match((await emergency(boss)).contacts[0].blocked ?? "", /contact/);
  await boss.api.removeMember(erin.id);
  assert.equal((await emergency(boss)).contacts.length, 0);
});

await step("taking over: new password and Secret Key, old ones and two-factor gone, everything else kept", async () => {
  const gran = await signup("gran");
  await addItem(gran, "Pension", "pension password");
  const otp = parseOtp((await gran.api.mfaSetup()).secret)!;
  await gran.api.mfaEnable((await totp(otp)).code);
  const id = await setUp(gran, bob, "takeover");
  await setUp(mallory, gran, "view"); // gran is also somebody else's contact
  await act(bob, id, "request");
  const nope = await passwordMaterial(gran.email, "too early for this", generateSecretKey());
  await fails(act(bob, id, "takeover", { salt: nope.salt, iterations: nope.iterations, verifier: nope.verifier, encSymKey: { iv: "a", ct: "b" } }), "too_early");
  await assert.rejects(signIn(gran), (e) => e instanceof MfaRequiredError);
  waitOver(id);
  const { symRaw } = await openAs(bob, id);
  const secretKey = generateSecretKey();
  const password = "bob chose a new passphrase";
  const fresh = await passwordMaterial(gran.email, password, secretKey);
  await act(bob, id, "takeover", { salt: fresh.salt, iterations: fresh.iterations, verifier: fresh.verifier, encSymKey: await encryptBytes(fresh.encKey, symRaw, "OPW-SYM-KEY") });
  await fails(gran.api.me(), 401);
  await assert.rejects(signIn(gran));
  const after = await signIn({ email: gran.email, password, secretKey });
  const st = await applySync(new KeyRing(after.keys), await after.api.sync(), {}, true);
  assert.deepEqual(Object.values(st.items).map((i) => i.title), ["Pension"]);
  assert.equal(after.session.user.mfaEnabled, false);
  assert.equal((await emergency(bob)).grantors.filter((g) => g.person.email === gran.email).length, 0);
  assert.match(mailsTo(gran.email).join("\n"), /taken over/);
  // whoever holds gran's account now doesn't inherit other people's trust
  assert.ok(!(await emergency(mallory)).contacts.some((c) => c.person.email === gran.email));
});

await step("password reset with a passkey needs the passkey itself, not just a session", async () => {
  const pat = await signup("pat");
  const key = new SoftwareSecurityKey(BASE);
  key.flags = AUTH_FLAGS.UP | AUTH_FLAGS.UV; // verifies the person, as passkeys must
  await registerAccountPasskey(pat.api, { proof: await proof(pat), userId: pat.id, symRaw: await rawSymKey(pat.keys), name: "Laptop", create: async (o) => splitPrf(await key.create(o)) });
  const assertion = async (k: SoftwareSecurityKey) => {
    const { challengeId, options } = await pat.api.passkeyOptions();
    return { challengeId, credential: await k.get(options) };
  };
  const secretKey = generateSecretKey();
  const password = "pat remembers this one";
  const fresh = await passwordMaterial(pat.email, password, secretKey);
  const material = { salt: fresh.salt, iterations: fresh.iterations, verifier: fresh.verifier, encSymKey: await encryptBytes(fresh.encKey, await rawSymKey(pat.keys), "OPW-SYM-KEY") };
  await assert.rejects(call(pat.token, "POST", "/api/me/recovery/passkey", { password: material }));
  await fails(call(null, "POST", "/api/me/recovery/passkey", { ...(await assertion(key)), password: material }), 401);
  await fails(call(mallory.token, "POST", "/api/me/recovery/passkey", { ...(await assertion(key)), password: material }), 401);
  const used = await assertion(key);
  assert.equal((await call<{ name: string }>(pat.token, "POST", "/api/me/recovery/passkey", used)).name, "Laptop");
  await fails(call(pat.token, "POST", "/api/me/recovery/passkey", used), "webauthn_expired"); // single use
  await call(pat.token, "POST", "/api/me/recovery/passkey", { ...(await assertion(key)), password: material });
  await assert.rejects(signIn(pat));
  await signIn({ email: pat.email, password, secretKey });
  // the account key didn't change, so the passkey still signs in and unlocks
  const again = await passkeyLogin(client(), async (o) => splitPrf(await key.get(o)), "recovery e2e");
  assert.equal(again.session.user.id, pat.id);
});

// ───────────────────────────── starting over ─────────────────────────────

const reset = <T>(action: string, body: Record<string, unknown>) => call<T>(null, "POST", "/api/auth/reset", { action, ...body });
async function toVerified(email: string) {
  const { resetId } = await reset<{ resetId: string }>("start", { email });
  return reset<ResetStatus>("verify", { resetId, code: mailWith(email, /^\d{6}$/m)[0] });
}
const phrase = "erase my data";
async function material(email: string) {
  const secretKey = generateSecretKey();
  const password = "a brand new passphrase";
  const m = await createAccountMaterial(email, password, secretKey);
  const vault = await newVaultRecord(PERSONAL, "personal", m.keys.publicKey);
  return { login: { email, password, secretKey }, body: { salt: m.salt, iterations: m.iterations, verifier: m.verifier, keyset: m.keyset, vault: vault.record } };
}
const complete = async (s: ResetStatus, email: string, token = s.token) => {
  const m = await material(email);
  await reset("complete", { resetId: s.resetId, token, phrase, ...m.body });
  return m.login;
};
const delayOver = (id: string) => sql("UPDATE account_resets SET ready_at = ? WHERE id = ?", Date.now() - 1000, id);
const unlockReset = (userId: string) => sql("UPDATE account_resets SET cancelled_at = NULL WHERE user_id = ?", userId);
const itemCount = (vaultId: string) => Number(rows("SELECT COUNT(*) n FROM items WHERE vault_id = ? AND deleted = 0", vaultId)[0].n);
const cancelToken = (email: string) => mailWith(email, /\/recover\/reset#cancel\.([^.\s]+)\.(\S+)/);

const frank = await signup("frank");
await addItem(frank, "Frank's mail", "x");

await step("starting over: an unknown address gets the same answer and no email", async () => {
  const r = await reset<{ resetId: string }>("start", { email: `ghost-${run}@example.com` });
  assert.equal(r.resetId.length, 24);
  assert.equal(mailsTo(`ghost-${run}@example.com`).length, 0);
});

await step("an attacker who only knows the address can't get past the emailed code", async () => {
  const { resetId } = await reset<{ resetId: string }>("start", { email: frank.email });
  const code = mailWith(frank.email, /^\d{6}$/m)[0];
  const wrong = code === "000000" ? "000001" : "000000";
  for (let i = 0; i < 5; i++) await fails(reset("verify", { resetId, code: wrong }), "bad_code");
  await fails(reset("verify", { resetId, code }), "bad_code");
  await fails(reset("confirm", { resetId, token: "guess", phrase }), 404);
  await fails(reset("complete", { resetId, token: "guess", phrase }), 404);
});

await step("it needs the phrase and the wait, and the link in the email cancels it", async () => {
  const s = await toVerified(frank.email);
  assert.equal(s.plan.items, 1);
  assert.equal(s.plan.wholeAccount, true);
  await fails(reset("confirm", { resetId: s.resetId, token: s.token, phrase: "yes" }), "phrase");
  await fails(complete(s, frank.email), "state");
  const w = await reset<ResetStatus>("confirm", { resetId: s.resetId, token: s.token, phrase });
  assert.ok(w.readyAt! - Date.now() > 6 * 24 * HOUR);
  assert.match(lastMail(frank.email), /permanently erase 1 vault, 1 item/);
  await fails(complete(s, frank.email), "too_early");
  assert.equal(itemCount(frank.vaultId), 1);
  const [, id, token] = cancelToken(frank.email);
  await fails(complete(s, frank.email, token), 404); // the cancel link can't complete it
  await reset("cancel", { resetId: id, token });
  delayOver(s.resetId);
  await fails(complete(s, frank.email), "reset_cancelled");
  assert.equal(itemCount(frank.vaultId), 1);
  await fails(toVerified(frank.email), "reset_locked");
  unlockReset(frank.id);
});

await step("a signed-in device sees it and cancels it; so does simply signing in", async () => {
  let s = await toVerified(frank.email);
  await reset("confirm", { resetId: s.resetId, token: s.token, phrase });
  assert.ok((await overview(frank)).reset.pending);
  await call(frank.token, "DELETE", "/api/me/recovery/reset");
  assert.equal((await overview(frank)).reset.pending, null);
  delayOver(s.resetId);
  await fails(complete(s, frank.email), "reset_cancelled");
  unlockReset(frank.id);

  // someone who reads Frank's email schedules it; Frank signs in
  s = await toVerified(frank.email);
  await reset("confirm", { resetId: s.resetId, token: s.token, phrase });
  await signIn(frank);
  delayOver(s.resetId);
  await fails(complete(s, frank.email), "reset_cancelled");
  assert.match(lastMail(frank.email), /cancelled by signing in|New sign-in/);
  assert.equal(itemCount(frank.vaultId), 1);
  unlockReset(frank.id);
});

await step("after the wait it erases that person's data only, and they're back with new keys", async () => {
  await fails(reset("start", { email: frank.email }), "rate_limited"); // five codes an hour for one address
  sql("DELETE FROM rate_limits");
  const s = await toVerified(frank.email);
  await reset("confirm", { resetId: s.resetId, token: s.token, phrase });
  delayOver(s.resetId);
  const before = itemCount(alice.vaultId);
  const creds = await complete(s, frank.email);
  await fails(complete(s, frank.email), "reset_expired"); // once only
  assert.equal(itemCount(frank.vaultId), 0);
  assert.equal(itemCount(alice.vaultId), before);
  await fails(frank.api.me(), 401);
  await assert.rejects(signIn(frank));
  const after = await signIn(creds);
  assert.equal(after.session.user.id, frank.id);
  const st = await applySync(new KeyRing(after.keys), await after.api.sync(), {}, true);
  assert.equal(st.vaults.length, 1);
  assert.equal(Object.keys(st.items).length, 0);
});

const mum = await signup("mum", { type: "family" });
const kid = await member(mum, "kid");

await step("self-service refuses the only owner of a shared account and team members", async () => {
  await fails(toVerified(mum.email), "reset_refused");
  const lead = await signup("lead", { type: "business" });
  const staff = await member(lead, "staff");
  await fails(toVerified(staff.email), "reset_refused");
  await fails(toVerified(lead.email), "reset_refused");
});

await step("a family member starts over: the family's data stays, and an organiser confirms them again", async () => {
  await addItem(mum, "Mum's safe", "x");
  await addItem(kid, "Kid's game", "x");
  const s = await toVerified(kid.email);
  assert.equal(s.plan.wholeAccount, false);
  await reset("confirm", { resetId: s.resetId, token: s.token, phrase });
  delayOver(s.resetId);
  const creds = await complete(s, kid.email);
  assert.equal(itemCount(kid.vaultId), 0);
  assert.equal(itemCount(mum.vaultId), 1);
  assert.equal((await signIn(creds)).session.user.state, "invited");
  await mum.api.confirmMember(kid.id, []);
});

await step("the operator command handles what self-service refuses, keeping everyone else's data", async () => {
  const script = fileURLToPath(new URL("../../../scripts/reset-account.mjs", import.meta.url));
  const operator = (...a: string[]) => execFileSync(process.execPath, ["--no-warnings", script, ...a, "--data-dir", DATA, "--url", BASE], { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] });
  assert.throws(() => operator(mum.email, "--yes"), /only owner/);
  assert.match(operator(mum.email, "--transfer-to", kid.email), /Nothing changed/);
  const out = operator(mum.email, "--transfer-to", kid.email, "--yes");
  const [, resetId, token] = out.match(/\/recover\/reset#([^.\s]+)\.(\S+)/)!;
  const s = await reset<ResetStatus>("status", { resetId, token });
  const kidVaultRows = rows("SELECT COUNT(*) n FROM vaults WHERE account_id = ? AND created_by = ?", mum.accountId, kid.id)[0].n;
  const creds = await complete(s, mum.email);
  assert.equal(itemCount(mum.vaultId), 0);
  assert.equal(rows("SELECT COUNT(*) n FROM vaults WHERE account_id = ? AND created_by = ?", mum.accountId, kid.id)[0].n, kidVaultRows);
  assert.equal(rows("SELECT role FROM users WHERE id = ?", kid.id)[0].role, "owner");
  assert.equal((await signIn(creds)).session.user.role, "member");
});

await step("deleting the contact's account removes the grant", async () => {
  const zed = await signup("zed");
  await setUp(alice, zed, "view");
  await zed.api.deleteMe(await proof(zed));
  assert.ok(!(await emergency(alice)).contacts.some((c) => c.person.email === zed.email));
});

console.log(`\n${passed} passed`);
