/**
 * End-to-end API test against a running server, using the real client-side protocol from @openpassword/core
 * (SRP sign-in, two-factor, groups, recovery, Travel Mode, share codes, SSO with a mock identity provider).
 *
 *   node --experimental-strip-types --no-warnings tests/api.e2e.ts http://localhost:3000 [path/to/.data]
 */
import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";
import { SignJWT, exportJWK, generateKeyPair } from "jose";
import {
  ApiClient,
  ApiError,
  KeyRing,
  MfaRequiredError,
  RECOVERY_AAD,
  SsoRequiredError,
  addRecoveryWraps,
  applySync,
  createAccountMaterial,
  createKeyset,
  createShareKey,
  createShareSecret,
  createSharedKeypair,
  decryptBytes,
  decryptFile,
  decryptJSON,
  encryptBytes,
  encryptFile,
  fileDigest,
  AttachmentIntegrityError,
  encryptItem,
  encryptJSON,
  generateSecretKey,
  groupAad,
  importAesKey,
  importPublicKey,
  importShareKey,
  login,
  mergeSyncRecords,
  newId,
  newItem,
  newVaultRecord,
  openSharedPrivateKey,
  parseOtp,
  passwordMaterial,
  randomBytes,
  rawSymKey,
  rewrapSymKey,
  srpAuthenticate,
  totp,
  unlockKeysetWithSymKey,
  unlockOfflineCopy,
  OfflinePasswordError,
  OFFLINE_COPY_VERSION,
  unwrapRaw,
  unwrapVaultKey,
  wrapRaw,
  wrapVaultKey,
  type Item,
  type OfflineCopy,
  type UnlockedKeyset,
  CredentialsChangedError,
  LinkCodeMismatchError,
  createRecoveryCode,
  deriveRecoveryCodeKeys,
  generateLinkCode,
  jwkThumbprint,
  linkApproverFinish,
  linkApproverStart,
  linkDeviceOpen,
  linkDeviceRespond,
  openRecoveryCodeSymKey,
  parseRecoveryCode,
  srpClientProof,
  decryptItem,
  itemFileIds,
  queueChange,
  replayOutbox,
  sameItemData,
  type ItemRecord,
  type OutboxChange,
  type OutboxEntry,
  type OutboxIO,
} from "../../../packages/core/src/index.ts";
import { SoftwareSecurityKey } from "../../../packages/core/src/webauthn-soft.ts";

const BASE = process.argv[2] ?? "http://localhost:3000";
const DATA = process.argv[3] ?? path.join(process.cwd(), ".data");
const run = Date.now().toString(36);
const PERSONAL = { name: "Personal", description: "", icon: "personal" as const, color: "#4f7cff" };
let passed = 0;
const step = async (name: string, fn: () => Promise<void>) => {
  await fn();
  passed++;
  console.log(`  ✓ ${name}`);
};

/** fetch with a cookie jar and no automatic redirects (for the SSO browser flow). */
function cookieFetch() {
  const jar = new Map<string, string>();
  const f = async (input: string | URL | Request, init: RequestInit = {}) => {
    const headers = new Headers(init.headers);
    if (jar.size) headers.set("cookie", [...jar].map(([k, v]) => `${k}=${v}`).join("; "));
    const res = await fetch(input, { ...init, headers, redirect: "manual" });
    for (const c of res.headers.getSetCookie()) {
      const [pair, ...attrs] = c.split(";");
      const [k, ...v] = pair.split("=");
      if (attrs.some((a) => /max-age=0/i.test(a.trim()))) jar.delete(k.trim());
      else jar.set(k.trim(), v.join("="));
    }
    return res;
  };
  return { fetch: f as typeof fetch, jar };
}

/** Sign-up, steps 1–2: email a code, read it from the outbox, exchange it for the signup token. */
async function verifyEmail(api: ApiClient, email: string): Promise<string> {
  const { verificationId } = await api.signupEmail(email);
  const code = lastMail(email).match(/^\d{6}$/m)?.[0];
  assert.ok(code, "verification code in the email");
  return (await api.signupEmailVerify(verificationId, code)).emailToken;
}

async function signupAccount(email: string, password: string, opts: { type?: "individual" | "business"; inviteToken?: string } = {}) {
  const api = new ApiClient({ baseUrl: BASE });
  const emailToken = opts.inviteToken ? undefined : await verifyEmail(api, email);
  const secretKey = generateSecretKey();
  const m = await createAccountMaterial(email, password, secretKey);
  const personal = await newVaultRecord(PERSONAL, "personal", m.keys.publicKey);
  const s = await api.signup({
    account: opts.inviteToken ? undefined : { name: `Acme ${run}`, type: opts.type ?? "individual" },
    inviteToken: opts.inviteToken,
    user: { name: email.split("@")[0], email },
    salt: m.salt,
    iterations: m.iterations,
    verifier: m.verifier,
    keyset: m.keyset,
    vault: { id: personal.record.id, encAttrs: personal.record.encAttrs, encVaultKey: personal.record.encVaultKey },
    deviceName: "e2e",
    emailToken,
  });
  api.token = s.token;
  return { api, email, password, secretKey, session: s, keys: m.keys, personalVaultId: personal.record.id };
}

async function openAll(api: ApiClient, keys: UnlockedKeyset) {
  const ring = new KeyRing(keys);
  const r = await api.sync();
  const st = await applySync(ring, r, {}, true);
  if (r.recoveryPublicKey) await addRecoveryWraps(api, ring, st.needsRecoveryWrap, r.recoveryPublicKey);
  return { ring, ...st };
}

async function put(api: ApiClient, key: CryptoKey, item: Item) {
  return api.putItem(item.id, { vaultId: item.vaultId, ...(await encryptItem(key, item)), baseVersion: item.version });
}

function lastMail(to: string): string {
  const dir = path.join(DATA, "outbox");
  const files = fs.readdirSync(dir).filter((f) => f.includes(to.replace(/[^a-z0-9@.]/gi, "_"))).sort();
  return fs.readFileSync(path.join(dir, files[files.length - 1]), "utf8");
}

/** An API client whose requests come from `ip` (X-Forwarded-For), so a long run doesn't trip per-IP sign-in limits. */
function clientFrom(ip: string, token?: string) {
  return new ApiClient({
    baseUrl: BASE,
    token: token ?? null,
    fetch: (input, init = {}) => {
      const h = new Headers(init.headers);
      h.set("x-forwarded-for", ip);
      return fetch(input, { ...init, headers: h });
    },
  });
}

/** Runs SQL against the server's database (to simulate time passing, or a server that tampers with messages). */
function dbRun(sql: string, ...params: (string | number | null)[]) {
  const db = new DatabaseSync(path.join(DATA, "openpassword.db"), { timeout: 5000 });
  try {
    return db.prepare(sql).run(...params);
  } finally {
    db.close();
  }
}

/** Every message in the outbox for an address (newest last). */
function mailsTo(to: string): string[] {
  const dir = path.join(DATA, "outbox");
  return fs.readdirSync(dir).filter((f) => f.includes(to.replace(/[^a-z0-9@.]/gi, "_"))).sort().map((f) => fs.readFileSync(path.join(dir, f), "utf8"));
}

// ───────────────────────────── mock OpenID Connect provider ─────────────────────────────

async function startIdp() {
  const { publicKey, privateKey } = await generateKeyPair("RS256");
  const jwk = { ...(await exportJWK(publicKey)), kid: "k1", alg: "RS256", use: "sig" };
  const codes = new Map<string, { nonce: string; email: string; challenge: string; redirect: string }>();
  const server = http.createServer(async (req, res) => {
    const u = new URL(req.url!, `http://${req.headers.host}`);
    const issuer = `http://${req.headers.host}`;
    if (u.pathname === "/.well-known/openid-configuration") {
      res.setHeader("content-type", "application/json");
      return res.end(JSON.stringify({ issuer, authorization_endpoint: `${issuer}/authorize`, token_endpoint: `${issuer}/token`, jwks_uri: `${issuer}/jwks` }));
    }
    if (u.pathname === "/jwks") {
      res.setHeader("content-type", "application/json");
      return res.end(JSON.stringify({ keys: [jwk] }));
    }
    if (u.pathname === "/authorize") {
      assert.equal(u.searchParams.get("code_challenge_method"), "S256");
      const code = newId();
      codes.set(code, { nonce: u.searchParams.get("nonce")!, email: u.searchParams.get("login_hint")!, challenge: u.searchParams.get("code_challenge")!, redirect: u.searchParams.get("redirect_uri")! });
      const back = new URL(u.searchParams.get("redirect_uri")!);
      back.searchParams.set("code", code);
      back.searchParams.set("state", u.searchParams.get("state")!);
      res.writeHead(302, { location: back.toString() });
      return res.end();
    }
    if (u.pathname === "/token" && req.method === "POST") {
      let body = "";
      for await (const chunk of req) body += chunk;
      const p = new URLSearchParams(body);
      const c = codes.get(p.get("code")!);
      const { createHash } = await import("node:crypto");
      const okPkce = c && createHash("sha256").update(p.get("code_verifier")!).digest("base64url") === c.challenge;
      if (!c || !okPkce || p.get("client_secret") !== "s3cret" || p.get("client_id") !== "opw") {
        res.writeHead(400);
        return res.end("bad request");
      }
      codes.delete(p.get("code")!);
      const idToken = await new SignJWT({ email: c.email, email_verified: true, nonce: c.nonce, name: "Dana SSO" })
        .setProtectedHeader({ alg: "RS256", kid: "k1" })
        .setIssuer(issuer)
        .setAudience("opw")
        .setSubject("sub-" + c.email)
        .setIssuedAt()
        .setExpirationTime("5m")
        .sign(privateKey);
      res.setHeader("content-type", "application/json");
      return res.end(JSON.stringify({ access_token: "x", id_token: idToken, token_type: "Bearer" }));
    }
    res.writeHead(404);
    res.end();
  });
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
  const port = (server.address() as { port: number }).port;
  return { issuer: `http://127.0.0.1:${port}`, close: () => server.close() };
}

/** Follows the SSO redirect chain the way a browser would; returns the final location on our server. */
async function ssoBrowserFlow(jarFetch: typeof fetch, startPath: string) {
  let res = await jarFetch(BASE + startPath);
  for (let i = 0; i < 5 && res.status === 302; i++) {
    const loc = res.headers.get("location")!;
    if (loc.startsWith("/")) return loc;
    res = await jarFetch(loc);
  }
  throw new Error(`unexpected SSO response ${res.status}`);
}

// ───────────────────────────── tests ─────────────────────────────

console.log(`OpenPassword API e2e against ${BASE}`);
const alice = await signupAccount(`alice-${run}@example.com`, "correct horse battery staple", { type: "business" });

// What the web app does for a new family/team account.
const recovery = await createSharedKeypair(RECOVERY_AAD);
await alice.api.putRecoveryKeys({ publicKey: recovery.publicKeyJwk, encPrivateKey: recovery.encPrivateKey, keys: [{ userId: alice.session.user.id, encKey: await wrapVaultKey(recovery.holderKey, alice.keys.publicKey) }] });
const team = (await alice.api.groups()).find((g) => g.name === "Team Members")!;
const teamKeys = await createSharedKeypair(groupAad(team.id));
await alice.api.initGroupKeys(team.id, { publicKey: teamKeys.publicKeyJwk, encPrivateKey: teamKeys.encPrivateKey, keys: [{ userId: alice.session.user.id, encGroupKey: await wrapVaultKey(teamKeys.holderKey, alice.keys.publicKey) }] });
const shared = await newVaultRecord({ name: "Shared", description: "", icon: "home", color: "#30a46c" }, "everyone", alice.keys.publicKey, recovery.publicKey);
await alice.api.createVault(shared.record);
await alice.api.grantVaultGroup(shared.record.id, { groupId: team.id, permission: "edit", encVaultKey: await wrapVaultKey(shared.key, teamKeys.publicKey) });
const wifi = newItem("WIRELESS_ROUTER", shared.record.id, alice.session.user.id);
wifi.title = "Office Wi-Fi";
await put(alice.api, shared.key, wifi);

await step("SRP: unknown emails get decoy parameters; wrong password/Secret Key fail; server proves itself", async () => {
  const anon = new ApiClient({ baseUrl: BASE });
  const a = await anon.srpStart(`nobody-${run}@example.com`);
  const b = await anon.srpStart(`nobody-${run}@example.com`);
  assert.equal(a.salt, b.salt);
  assert.notEqual(a.B, b.B);
  const ok = await login(new ApiClient({ baseUrl: BASE }), alice, "e2e");
  assert.equal(ok.session.user.email, alice.email);
  await assert.rejects(login(new ApiClient({ baseUrl: BASE }), { ...alice, password: "nope nope" }, "e2e"), (e: ApiError) => e.status === 401);
  await assert.rejects(login(new ApiClient({ baseUrl: BASE }), { ...alice, secretKey: generateSecretKey() }, "e2e"), (e: ApiError) => e.status === 401);
  await assert.rejects(anon.srpVerify({ handshakeId: a.handshakeId, A: "0", M1: "00", deviceName: "x" }), (e: ApiError) => e.status === 401);
});

await step("sign-up email verification: codes, single-use tokens, no account enumeration", async () => {
  const anon = new ApiClient({ baseUrl: BASE });
  assert.deepEqual(await anon.signupConfig(), { open: true, emailVerification: true });
  const email = `verify-${run}@example.com`;
  const material = await createAccountMaterial(email, "a long enough password", generateSecretKey());
  const vault = await newVaultRecord(PERSONAL, "personal", material.keys.publicKey);
  const body = {
    account: { name: "Verify", type: "individual" as const },
    user: { name: "Verify", email },
    salt: material.salt,
    iterations: material.iterations,
    verifier: material.verifier,
    keyset: material.keyset,
    vault: { id: vault.record.id, encAttrs: vault.record.encAttrs, encVaultKey: vault.record.encVaultKey },
    deviceName: "e2e",
  };
  await assert.rejects(anon.signup(body), (e: ApiError) => e.code === "email_unverified", "no token");
  await assert.rejects(anon.signup({ ...body, emailToken: "made.up" }), (e: ApiError) => e.code === "email_unverified", "forged token");
  const { verificationId } = await anon.signupEmail(email);
  await assert.rejects(anon.signupEmailVerify(verificationId, "000000"), (e: ApiError) => e.code === "code_invalid");
  const code = lastMail(email).match(/^\d{6}$/m)![0];
  const { emailToken } = await anon.signupEmailVerify(verificationId, code);
  await assert.rejects(anon.signupEmailVerify(verificationId, code), (e: ApiError) => e.code === "code_expired", "codes are single-use");
  await assert.rejects(anon.signup({ ...body, user: { ...body.user, email: `other-${run}@example.com` }, emailToken }), (e: ApiError) => e.code === "email_unverified", "token is bound to the address");
  const s = await anon.signup({ ...body, emailToken });
  assert.equal(s.user.email, email);
  await assert.rejects(new ApiClient({ baseUrl: BASE }).signup({ ...body, emailToken }), (e: ApiError) => e.status === 400 || e.status === 409, "tokens are single-use");
  // an address that already has an account gets the same response, and an email saying so instead of a code
  const again = await anon.signupEmail(alice.email);
  assert.ok(again.verificationId);
  assert.match(lastMail(alice.email), /already has one/);
  assert.doesNotMatch(lastMail(alice.email), /^\d{6}$/m);
  // too many wrong guesses lock the code
  const v = await anon.signupEmail(`guess-${run}@example.com`);
  for (let i = 0; i < 5; i++) await anon.signupEmailVerify(v.verificationId, "000000").catch(() => {});
  const right = lastMail(`guess-${run}@example.com`).match(/^\d{6}$/m)![0];
  await assert.rejects(anon.signupEmailVerify(v.verificationId, right), (e: ApiError) => e.code === "code_expired");
});

await step("offline copy: built from a real sync, unlocked without the server, wrong password rejected", async () => {
  const l = await login(new ApiClient({ baseUrl: BASE }), alice, "offline");
  const api = new ApiClient({ baseUrl: BASE, token: l.session.token });
  const r = await api.sync();
  const records = mergeSyncRecords(null, r, true);
  const copy: OfflineCopy = { version: OFFLINE_COPY_VERSION, userId: l.session.user.id, email: alice.email, kdf: l.kdf, keyset: l.session.keyset, user: l.session.user, account: l.session.account, policies: null, savedAt: Date.now(), ...records };
  const opened = await unlockOfflineCopy(copy, alice.password, alice.secretKey);
  assert.ok(opened.state.vaults.some((v) => v.name === "Shared"));
  assert.ok(Object.values(opened.state.items).some((i) => i.title === "Office Wi-Fi"));
  await assert.rejects(unlockOfflineCopy(copy, "not the password", alice.secretKey), OfflinePasswordError);
});

let aliceRing: KeyRing;
const login1 = newItem("LOGIN", alice.personalVaultId, alice.session.user.id);
await step("items: create, update, conflict, id-bound ciphertext, delta sync tombstone", async () => {
  const o = await openAll(alice.api, alice.keys);
  aliceRing = o.ring;
  const pk = aliceRing.vaultKeys.get(alice.personalVaultId)!;
  login1.title = "GitHub";
  login1.sections[0].fields[1].value = "hunter2-but-longer";
  assert.equal((await put(alice.api, pk, login1)).version, 1);
  login1.version = 1;
  assert.equal((await put(alice.api, pk, { ...login1, title: "GitHub (work)" })).version, 2);
  await assert.rejects(put(alice.api, pk, { ...login1, title: "stale" }), (e: ApiError) => e.status === 409);
  const r = await alice.api.sync();
  await assert.rejects(decryptJSON(pk, r.items.find((i) => i.id === login1.id)!.enc, "other-id"));
  const tmp = newItem("SECURE_NOTE", alice.personalVaultId);
  await put(alice.api, pk, tmp);
  const since = (await alice.api.sync()).serverTime;
  await alice.api.deleteItem(tmp.id);
  assert.ok((await alice.api.sync(since)).items.find((i) => i.id === tmp.id)?.deleted);
});

await step("offline changes: 409 carries the current record, a repeated save is recognised, 410 after deletion, replay merges or keeps both", async () => {
  const pk = aliceRing.vaultKeys.get(alice.personalVaultId)!;
  const vid = alice.personalVaultId;
  // a save based on an old version gets the server's current record back
  const stale = await put(alice.api, pk, { ...login1, title: "stale" }).catch((e: unknown) => e);
  assert.ok(stale instanceof ApiError && stale.status === 409 && stale.code === "conflict");
  const current = (stale.data as { current: ItemRecord }).current;
  assert.equal(current.version, 2);
  assert.equal((await decryptItem(pk, current)).title, "GitHub (work)");
  // the same save sent again (its answer was lost): 409 with exactly what was sent, so a replay knows it's done
  const note = { ...newItem("SECURE_NOTE", vid), title: "Written offline" };
  await put(alice.api, pk, note);
  const dup = (await put(alice.api, pk, note).catch((e: unknown) => e)) as ApiError;
  assert.equal(dup.status, 409);
  assert.ok(sameItemData(await decryptItem(pk, (dup.data as { current: ItemRecord }).current), note));
  // an item deleted permanently meanwhile: 410
  await alice.api.deleteItem(note.id);
  await assert.rejects(put(alice.api, pk, { ...note, version: 1 }), (e: ApiError) => e.status === 410 && e.code === "deleted");

  // the web app's offline queue (packages/core/src/outbox.ts), replayed against this server
  const io: OutboxIO = { put: (id, b) => alice.api.putItem(id, b), open: (rec) => decryptItem(pk, rec), seal: (it) => encryptItem(pk, it), copyTitle: (x) => `${x} (conflicted copy)` };
  const saveThere = async (it: Item): Promise<Item> => ({ ...it, version: (await put(alice.api, pk, it)).version });
  const changeOf = async (it: Item, base: Item | null): Promise<OutboxChange> => {
    const e = await encryptItem(pk, it);
    const b = base && (await encryptItem(pk, base));
    return { itemId: it.id, vaultId: it.vaultId, ...e, fileIds: itemFileIds(it), baseVersion: base?.version ?? 0, base: b && base ? { vaultId: base.vaultId, state: b.state, enc: b.enc } : null };
  };
  const a = await saveThere({ ...newItem("LOGIN", vid), title: "Merge me" });
  const b = await saveThere({ ...newItem("LOGIN", vid), title: "Conflict" });
  const c = await saveThere({ ...newItem("SECURE_NOTE", vid), title: "Deleted elsewhere" });
  const d = await saveThere({ ...newItem("SECURE_NOTE", vid), title: "Trashed here" });
  const fresh = { ...newItem("SECURE_NOTE", vid), title: "New offline" };
  let q: OutboxEntry[] = [];
  q = queueChange(q, await changeOf({ ...a, notes: "offline note", favorite: true }, a), 1);
  q = queueChange(q, await changeOf({ ...b, title: "Conflict (mine)" }, b), 2);
  q = queueChange(q, await changeOf({ ...c, notes: "kept" }, c), 3);
  q = queueChange(q, await changeOf({ ...d, trashedAt: Date.now() }, d), 4);
  q = queueChange(q, await changeOf(fresh, null), 5);
  q = queueChange(q, await changeOf({ ...newItem("SECURE_NOTE", "novault0000000000000"), title: "In a vault I can't open" }, null), 6);
  // meanwhile, on another device
  await saveThere({ ...a, title: "Merge me (renamed)" });
  await saveThere({ ...b, title: "Conflict (theirs)" });
  await alice.api.deleteItem(c.id);
  await alice.api.deleteItem(d.id);

  const replay = async () => {
    const kinds: string[] = [];
    const r = await replayOutbox(q, io, (o) => void kinds.push(o.kind));
    assert.equal(r.stopped, null);
    return kinds;
  };
  assert.deepEqual(await replay(), ["merged", "copied", "recreated", "dropped", "saved", "refused"]);
  const items = (await openAll(alice.api, alice.keys)).items;
  assert.deepEqual([items[a.id].title, items[a.id].notes, items[a.id].favorite], ["Merge me (renamed)", "offline note", true], "both changes kept");
  assert.equal(items[b.id].title, "Conflict (theirs)", "the other device's version stays");
  assert.equal(Object.values(items).filter((i) => i.title === "Conflict (mine) (conflicted copy)").length, 1, "mine is a copy");
  assert.equal(Object.values(items).filter((i) => i.title === "Deleted elsewhere" && i.notes === "kept").length, 1, "re-created");
  assert.ok(!items[c.id] && !items[d.id]);
  assert.equal(items[fresh.id]?.title, "New offline");
  // the whole queue replayed again (as after answers lost on the way): nothing is saved twice
  assert.deepEqual(await replay(), ["merged", "copied", "recreated", "dropped", "saved", "refused"]);
  const again = (await openAll(alice.api, alice.keys)).items;
  assert.equal(Object.keys(again).length, Object.keys(items).length);
  assert.equal(again[a.id].version, items[a.id].version);
  assert.equal(again[fresh.id].version, 1);
  // tidy up for the steps below
  for (const it of Object.values(again)) if ([a.id, b.id, fresh.id].includes(it.id) || it.title.startsWith("Conflict (mine)") || it.title === "Deleted elsewhere") await alice.api.deleteItem(it.id);
});

let bob: Awaited<ReturnType<typeof signupAccount>>;
await step("invite (emailed) → accept → confirm through the Team Members group key → member opens Shared vault", async () => {
  const inv = await alice.api.invite({ email: `bob-${run}@example.com`, role: "member" });
  assert.match(lastMail(`bob-${run}@example.com`), /signup\?invite=/);
  bob = await signupAccount(`bob-${run}@example.com`, "another long passphrase here", { inviteToken: inv.token });
  assert.equal(bob.session.user.state, "invited");
  const m = (await alice.api.adminMembers()).find((x) => x.email === bob.email)!;
  await alice.api.confirmMember(m.id, [], [{ groupId: team.id, encGroupKey: await wrapVaultKey(teamKeys.holderKey, await importPublicKey(m.publicKey!)) }]);
  const o = await openAll(bob.api, bob.keys);
  const v = o.vaults.find((x) => x.id === shared.record.id);
  assert.equal(v?.name, "Shared");
  assert.equal(o.items[wifi.id]?.title, "Office Wi-Fi");
  assert.ok(!o.vaults.some((x) => x.id === alice.personalVaultId));
  await assert.rejects(bob.api.adminMembers(), (e: ApiError) => e.status === 403);
});

await step("custom group with keys: vault granted to group, member gains then loses access", async () => {
  const gid = newId();
  const g = await createSharedKeypair(groupAad(gid));
  const bobInfo = (await alice.api.adminMembers()).find((x) => x.email === bob.email)!;
  await alice.api.createGroup({ id: gid, name: "Engineering", description: "", publicKey: g.publicKeyJwk, encPrivateKey: g.encPrivateKey, keys: [{ userId: alice.session.user.id, encGroupKey: await wrapVaultKey(g.holderKey, alice.keys.publicKey) }] });
  const eng = await newVaultRecord({ name: "Eng", description: "", icon: "code", color: "#8e4ec6" }, "shared", alice.keys.publicKey, recovery.publicKey);
  await alice.api.createVault(eng.record);
  await alice.api.grantVaultGroup(eng.record.id, { groupId: gid, permission: "view", encVaultKey: await wrapVaultKey(eng.key, g.publicKey) });
  await alice.api.updateGroup(gid, { memberIds: [bobInfo.id], keys: [{ userId: bobInfo.id, encGroupKey: await wrapVaultKey(g.holderKey, await importPublicKey(bobInfo.publicKey!)) }] });
  let o = await openAll(bob.api, bob.keys);
  const v = o.vaults.find((x) => x.id === eng.record.id);
  assert.equal(v?.name, "Eng");
  assert.equal(v?.permission, "view");
  await assert.rejects(put(bob.api, o.ring.vaultKeys.get(eng.record.id)!, newItem("SECURE_NOTE", eng.record.id)), (e: ApiError) => e.status === 403);
  await alice.api.updateGroup(gid, { memberIds: [] });
  o = await openAll(bob.api, bob.keys);
  assert.ok(!o.vaults.some((x) => x.id === eng.record.id));
});

let aliceOtp: NonNullable<ReturnType<typeof parseOtp>>;
/** A TOTP code for Alice that hasn't been used yet: the next time step's (the server accepts ±1 step, each once). */
const aliceCode = async () => (await totp(aliceOtp, Date.now() + aliceOtp.period * 1000)).code;
await step("two-factor: setup, sign-in challenge, replay refused, recovery code single-use, policy enforcement", async () => {
  const { uri } = await bob.api.mfaSetup();
  const p = parseOtp(uri)!;
  const now = Date.now();
  const { recoveryCodes } = await bob.api.mfaEnable((await totp(p, now)).code);
  assert.equal(recoveryCodes.length, 10);
  const err = await login(new ApiClient({ baseUrl: BASE }), bob, "e2e").catch((e) => e);
  assert.ok(err instanceof MfaRequiredError);
  await assert.rejects(err.complete({ code: (await totp(p, now)).code }), (e: ApiError) => e.code === "bad_code", "replayed code is refused");
  const err2 = (await login(new ApiClient({ baseUrl: BASE }), bob, "e2e").catch((e) => e)) as MfaRequiredError;
  assert.equal((await err2.complete({ recoveryCode: recoveryCodes[0] })).session.user.email, bob.email);
  const err3 = (await login(new ApiClient({ baseUrl: BASE }), bob, "e2e").catch((e) => e)) as MfaRequiredError;
  await assert.rejects(err3.complete({ recoveryCode: recoveryCodes[0] }), (e: ApiError) => e.code === "bad_code");

  await alice.api.updatePolicies({ requireTwoFactor: true });
  await assert.rejects(alice.api.sync(), (e: ApiError) => e.code === "mfa_setup_required", "owner without 2FA is blocked");
  const me = await alice.api.me();
  assert.equal(me.mfaSetupRequired, true);
  assert.ok(await bob.api.sync(), "member with 2FA keeps working");
  const s = await alice.api.mfaSetup();
  aliceOtp = parseOtp(s.uri)!;
  await alice.api.mfaEnable((await totp(aliceOtp)).code);
  assert.ok(await alice.api.sync());
  await alice.api.updatePolicies({ requireTwoFactor: false });
  await alice.api.resetMemberMfa((await alice.api.adminMembers()).find((x) => x.email === bob.email)!.id);
  assert.equal((await login(new ApiClient({ baseUrl: BASE }), bob, "e2e")).session.user.mfaEnabled, false);

  // Turning the app on again right away works: a reset (and a new setup) starts a new replay counter. Before the fix
  // the counter of the earlier secret refused every code from the same 30-second step.
  const t = Date.now();
  const bobApi = new ApiClient({ baseUrl: BASE, token: (await login(new ApiClient({ baseUrl: BASE }), bob, "e2e")).session.token });
  await bobApi.mfaEnable((await totp(parseOtp((await bobApi.mfaSetup()).uri)!, t)).code);
  await alice.api.resetMemberMfa((await alice.api.adminMembers()).find((x) => x.email === bob.email)!.id);
  const bobApi2 = new ApiClient({ baseUrl: BASE, token: (await login(new ApiClient({ baseUrl: BASE }), bob, "e2e")).session.token });
  const again = await bobApi2.mfaEnable((await totp(parseOtp((await bobApi2.mfaSetup()).uri)!, t)).code);
  assert.equal(again.recoveryCodes.length, 10, "re-enabled within the same 30 s");
  // the admin reset ended bob's sessions with a reason his devices can show
  await assert.rejects(bobApi.sync(), (e: ApiError) => e.status === 401 && e.code === "session_revoked" && (e.data as { reason: string }).reason === "two_factor_reset");
  await alice.api.resetMemberMfa((await alice.api.adminMembers()).find((x) => x.email === bob.email)!.id);
});

await step("Travel Mode hides vaults that aren't safe for travel", async () => {
  // fresh sign-in (the admin's 2FA reset signed Bob out everywhere)
  bob.api = (await login(new ApiClient({ baseUrl: BASE }), bob, "e2e")).session && new ApiClient({ baseUrl: BASE });
  const l = await login(bob.api, bob, "e2e");
  bob.keys = l.keys;
  const bobId = l.session.user.id;
  await alice.api.updateMember(bobId, { travelMode: true });
  let o = await openAll(bob.api, bob.keys);
  assert.equal(o.travelMode, true);
  assert.equal(o.vaults.length, 0);
  await alice.api.updateVault(shared.record.id, { travelSafe: true });
  o = await openAll(bob.api, bob.keys);
  assert.deepEqual(o.vaults.map((v) => v.id), [shared.record.id]);
  await assert.rejects(bob.api.downloadFile("nope"), (e: ApiError) => e.status === 404);
  await alice.api.updateMember(bobId, { travelMode: false });
  o = await openAll(bob.api, bob.keys);
  assert.equal(o.vaults.length, 2);
});

await step("Travel Mode hardening: fresh sign-in to turn it off, managed by an admin, no hidden vault keys", async () => {
  const bobId = (await alice.api.adminMembers()).find((x) => x.email === bob.email)!.id;
  // managed: only another owner or administrator can turn it off
  let m = await alice.api.updateMember(bobId, { travelMode: true, travelManaged: true });
  assert.equal(m.travelMode, true);
  assert.equal(m.travelManaged, true);
  assert.equal((await alice.api.adminMembers()).find((x) => x.id === bobId)!.travelManaged, true);
  assert.equal((await bob.api.me()).user.travelManaged, true);
  await assert.rejects(bob.api.updateMe({ travelMode: false, proof: (await srpAuthenticate(bob.api, bob)).proof }), (e: ApiError) => e.status === 403);
  assert.equal((await bob.api.me()).user.travelMode, true);
  m = await alice.api.updateMember(bobId, { travelMode: false });
  assert.equal(m.travelMode, false);
  assert.equal(m.travelManaged, false);
  await assert.rejects(alice.api.updateMember((await alice.api.me()).user.id, { travelMode: true, travelManaged: true }), (e: ApiError) => e.status === 400, "nobody manages their own");

  // the admin in Travel Mode: no keys for vaults that aren't safe for travel, no account recovery
  const eng = await newVaultRecord({ name: "Not for travel", description: "", icon: "code", color: "#8e4ec6" }, "shared", alice.keys.publicKey, recovery.publicKey);
  await alice.api.createVault(eng.record);
  assert.ok((await alice.api.adminVaults()).find((v) => v.id === eng.record.id)!.encVaultKey);
  await alice.api.updateMe({ travelMode: true });
  const av = await alice.api.adminVaults();
  assert.equal(av.find((v) => v.id === eng.record.id)!.encVaultKey, null, "hidden vault's key stays on the server");
  assert.ok(av.find((v) => v.id === shared.record.id)!.encVaultKey, "travel-safe vault keeps its key");
  assert.ok(!(await alice.api.sync()).vaults.some((v) => v.id === eng.record.id));
  await assert.rejects(alice.api.memberRecoveryMaterial(bobId), (e: ApiError) => e.code === "travel_mode");
  await assert.rejects(alice.api.updateVault(shared.record.id, { travelSafe: true }), (e: ApiError) => e.code === "travel_mode");
  const clear = await fetch(`${BASE}/api/me/clear-cache`, { method: "POST", headers: { authorization: `Bearer ${alice.api.token}` } });
  assert.equal(clear.status, 204);
  assert.equal(clear.headers.get("clear-site-data"), '"cache"');

  // turning it off: a fresh SRP proof (password + Secret Key) and, with two-factor on, a code — in that request
  await assert.rejects(alice.api.updateMe({ travelMode: false }), (e: ApiError) => e.code === "proof_required");
  const wrong = await srpAuthenticate(alice.api, { ...alice, password: "not the password" });
  await assert.rejects(alice.api.updateMe({ travelMode: false, proof: wrong.proof, otp: "123456" }), (e: ApiError) => e.status === 401);
  await assert.rejects(alice.api.updateMe({ travelMode: false, proof: (await srpAuthenticate(alice.api, alice)).proof }), (e: ApiError) => e.code === "mfa_required");
  await assert.rejects(alice.api.updateMe({ travelMode: false, proof: (await srpAuthenticate(alice.api, alice)).proof, otp: "000000" }), (e: ApiError) => e.code === "mfa_invalid");
  await assert.rejects(alice.api.updateMember((await alice.api.me()).user.id, { travelMode: false }), (e: ApiError) => e.code === "proof_required", "the admin console asks too");
  assert.equal((await alice.api.me()).user.travelMode, true);
  const off = await alice.api.updateMe({ travelMode: false, proof: (await srpAuthenticate(alice.api, alice)).proof, otp: await aliceCode() });
  assert.equal(off.travelMode, false);
  assert.ok((await alice.api.sync()).vaults.some((v) => v.id === eng.record.id));
  await alice.api.deleteVault(eng.record.id);
});

await step("share links (format 2): retrieval token from the fragment secret; the id alone opens and burns nothing", async () => {
  const anon = new ApiClient({ baseUrl: BASE });
  const s = await createShareSecret();
  await alice.api.createShare({ id: s.id, vaultId: alice.personalVaultId, itemId: login1.id, enc: await encryptJSON(s.key, { title: "GitHub" }, `share:${s.id}`), expiresAt: Date.now() + 3600e3, oneTime: true, emails: [], tokenHash: s.tokenHash });
  const other = await createShareSecret();
  // without the token — by id (old GET), no token, someone else's token — it looks like no link at all
  await assert.rejects(anon.getShare(s.id), (e: ApiError) => e.status === 410 && e.code === "expired");
  await assert.rejects(anon.openShare(s.id, null), (e: ApiError) => e.status === 410 && e.code === "expired");
  await assert.rejects(anon.openShare(s.id, other.token), (e: ApiError) => e.status === 410 && e.code === "expired");
  await assert.rejects(anon.openShare(s.id, "not-a-token"), (e: ApiError) => e.status === 410);
  await assert.rejects(anon.openShare(newId(), s.token), (e: ApiError) => e.status === 410 && e.code === "expired");
  // …and none of that used up the one-time link
  const rec = await anon.openShare(s.id, s.token);
  assert.equal((await decryptJSON<{ title: string }>(s.key, rec.enc, `share:${s.id}`)).title, "GitHub");
  assert.equal(rec.views, 1);
  await assert.rejects(anon.openShare(s.id, s.token), (e: ApiError) => e.status === 410, "one-time link used up");
  // the server keeps only sha256(token)
  const db = new DatabaseSync(path.join(DATA, "openpassword.db"), { readOnly: true });
  const row = db.prepare("SELECT token_hash FROM shares WHERE id = ?").get(s.id) as { token_hash: string };
  db.close();
  assert.equal(row.token_hash, crypto.createHash("sha256").update(Buffer.from(s.token, "base64url")).digest("hex"));
  assert.notEqual(row.token_hash, s.token);

  // email-restricted: without the token no code is even sent
  const dave = `dave-${run}@example.com`;
  const r = await createShareSecret();
  await alice.api.createShare({ id: r.id, vaultId: alice.personalVaultId, itemId: login1.id, enc: await encryptJSON(r.key, { title: "y" }, `share:${r.id}`), expiresAt: Date.now() + 3600e3, oneTime: false, emails: [dave], tokenHash: r.tokenHash });
  await assert.rejects(anon.openShare(r.id, null, dave), (e: ApiError) => e.status === 410);
  assert.equal(mailsTo(dave).length, 0);
  await assert.rejects(anon.openShare(r.id, r.token), (e: ApiError) => e.code === "email_required");
  await assert.rejects(anon.openShare(r.id, r.token, dave), (e: ApiError) => e.code === "code_sent");
  const code = lastMail(dave).match(/\n(\d{6})\n/)![1];
  await assert.rejects(anon.openShare(r.id, other.token, dave, code), (e: ApiError) => e.status === 410);
  assert.equal((await decryptJSON<{ title: string }>(r.key, (await anon.openShare(r.id, r.token, dave, code)).enc, `share:${r.id}`)).title, "y");
  // a malformed token hash is refused when the link is made
  await assert.rejects(
    alice.api.createShare({ id: newId() + "tokenh", vaultId: alice.personalVaultId, itemId: login1.id, enc: { iv: "a", ct: "b" }, expiresAt: Date.now() + 3600e3, oneTime: false, emails: [], tokenHash: "abc" }),
    (e: ApiError) => e.status === 400,
  );
});

await step("share links (format 1, older links): still open by id until they expire; one-time, email code, revoke, policy maximum", async () => {
  const { key, fragment } = await createShareKey();
  const id = newId() + "abcdef";
  await alice.api.createShare({ id, vaultId: alice.personalVaultId, itemId: login1.id, enc: await encryptJSON(key, { title: "GitHub" }, `share:${id}`), expiresAt: Date.now() + 3600e3, oneTime: true, emails: [] });
  const anon = new ApiClient({ baseUrl: BASE });
  const rec = await anon.getShare(id);
  assert.equal((await decryptJSON<{ title: string }>(await importShareKey(fragment), rec.enc, `share:${id}`)).title, "GitHub");
  await assert.rejects(anon.getShare(id), (e: ApiError) => e.status === 410);
  await assert.rejects(anon.openShare(id, null), (e: ApiError) => e.status === 410);
  // the share page opens older links with POST …/open and no token
  const id1 = newId() + "fmt1op";
  await alice.api.createShare({ id: id1, vaultId: alice.personalVaultId, itemId: login1.id, enc: await encryptJSON(key, { title: "old" }, `share:${id1}`), expiresAt: Date.now() + 3600e3, oneTime: false, emails: [] });
  assert.equal((await decryptJSON<{ title: string }>(await importShareKey(fragment), (await anon.openShare(id1, null)).enc, `share:${id1}`)).title, "old");

  const id2 = newId() + "ghijkl";
  const carol = `carol-${run}@example.com`;
  await alice.api.createShare({ id: id2, vaultId: alice.personalVaultId, itemId: login1.id, enc: await encryptJSON(key, { title: "x" }, `share:${id2}`), expiresAt: Date.now() + 3600e3, oneTime: false, emails: [carol] });
  await assert.rejects(anon.getShare(id2), (e: ApiError) => e.code === "email_required");
  await assert.rejects(anon.getShare(id2, `mallory-${run}@example.com`), (e: ApiError) => e.code === "code_sent", "same answer for addresses it wasn't shared with");
  await assert.rejects(anon.getShare(id2, carol), (e: ApiError) => e.code === "code_sent");
  const code = lastMail(carol).match(/\n(\d{6})\n/)![1];
  await assert.rejects(anon.getShare(id2, carol, code === "000000" ? "111111" : "000000"), (e: ApiError) => e.code === "code_invalid");
  assert.ok(await anon.getShare(id2, carol, code));
  await alice.api.revokeShare(id2);
  await assert.rejects(anon.getShare(id2, carol, code), (e: ApiError) => e.status === 410);
  await assert.rejects(
    alice.api.createShare({ id: newId() + "zzzzzz", vaultId: alice.personalVaultId, itemId: login1.id, enc: { iv: "a", ct: "b" }, expiresAt: Date.now() + 40 * 864e5, oneTime: false, emails: [] }),
    (e: ApiError) => e.status === 400,
  );
});

await step("attachments: encrypted upload/download; other people can't read them", async () => {
  const pk = aliceRing.vaultKeys.get(alice.personalVaultId)!;
  const bytes = new TextEncoder().encode("secret document") as Uint8Array<ArrayBuffer>;
  const { id } = await alice.api.uploadFile(alice.personalVaultId, await encryptFile(pk, bytes));
  const ref = { sha256: await fileDigest(bytes) };
  assert.equal(new TextDecoder().decode(await decryptFile(pk, await alice.api.downloadFile(id), ref)), "secret document");
  // the server can't swap in another file, even one encrypted with the same vault key
  const other = await alice.api.uploadFile(alice.personalVaultId, await encryptFile(pk, new TextEncoder().encode("other document") as Uint8Array<ArrayBuffer>));
  await assert.rejects(decryptFile(pk, await alice.api.downloadFile(other.id), ref), AttachmentIntegrityError);
  await assert.rejects(bob.api.downloadFile(id), (e: ApiError) => e.status === 404);
});

await step("signing in during an admin-started recovery cancels it (after two-factor), notifies, logs it and starts a cooldown", async () => {
  const bobId = (await alice.api.adminMembers()).find((x) => x.email === bob.email)!.id;
  // Bob has two-factor on: his password alone mustn't cancel anything.
  const { uri } = await bob.api.mfaSetup();
  // (next time step: the previous test already used this one's code; codes can't be reused)
  const { recoveryCodes } = await bob.api.mfaEnable((await totp(parseOtp(uri)!, Date.now() + 30_000)).code);
  const { link } = await alice.api.startMemberRecovery(bobId);
  const token = new URL(link).searchParams.get("token")!;
  const anon = new ApiClient({ baseUrl: BASE });
  const mailsBefore = { alice: mailsTo(alice.email).length, bob: mailsTo(bob.email).length };

  const challenge = (await login(new ApiClient({ baseUrl: BASE }), bob, "e2e").catch((e) => e)) as MfaRequiredError;
  assert.ok(challenge instanceof MfaRequiredError, "the current password still works during recovery; two-factor comes next");
  assert.equal((await anon.recoveryInfo(token)).email, bob.email, "not cancelled before two-factor is done");
  const signedIn = await challenge.complete({ recoveryCode: recoveryCodes[0] });
  assert.equal(signedIn.session.user.state, "active", "signed in, recovery cancelled");

  await assert.rejects(anon.recoveryInfo(token), (e: ApiError) => e.status === 404, "the recovery link stops working");
  await assert.rejects(
    anon.recoverySubmit({ token, salt: "", iterations: 0, verifier: "", keyset: {} as never }),
    (e: ApiError) => e.status === 404,
    "and can't be used to set a new password",
  );
  const toAlice = mailsTo(alice.email).slice(mailsBefore.alice);
  assert.ok(toAlice.some((m) => /Subject: Account recovery for .+ was cancelled/.test(m) && m.includes(bob.email)), "the admin who started it is told");
  const toBob = mailsTo(bob.email).slice(mailsBefore.bob);
  assert.ok(toBob.some((m) => /Subject: Account recovery for your .+ account was cancelled/.test(m)), "the person is told");
  const logged = await alice.api.activity({ action: "recovery.cancel_signin" });
  assert.ok(logged.some((a) => a.targetId === bobId && a.userId === bobId && (a.details.startedBy as string[]).includes(alice.session.user.id)), "activity log");

  // A new recovery has to wait for the cooldown (RECOVERY_COOLDOWN_HOURS, default 24 h)…
  const refused = (await alice.api.startMemberRecovery(bobId).catch((e) => e)) as ApiError;
  assert.equal(refused.code, "recovery_cooldown");
  const until = (refused.data as { until: number }).until;
  assert.ok(until > Date.now() + 3600_000, "cooldown in the future");
  // …which is moved into the past here; the next test starts a recovery for Bob again.
  const db = new DatabaseSync(path.join(DATA, "openpassword.db"));
  db.prepare("UPDATE users SET recovery_cancelled_at = recovery_cancelled_at - ? WHERE id = ?").run(until - Date.now() + 60_000, bobId);
  db.close();

  // Clean up: an administrator resets Bob's two-factor (which signs him out everywhere); he signs in again.
  await alice.api.resetMemberMfa(bobId);
  bob.api = new ApiClient({ baseUrl: BASE });
  bob.keys = (await login(bob.api, bob, "e2e")).keys;
});

await step("account recovery: admin starts → person sets new password → admin re-wraps keys → person is back in", async () => {
  // Bob saves something in his Personal vault (its key gets a recovery copy on sync).
  let o = await openAll(bob.api, bob.keys);
  const bobPersonal = o.vaults.find((v) => v.type === "personal")!;
  const note = newItem("SECURE_NOTE", bobPersonal.id);
  note.title = "Bob's diary";
  await put(bob.api, o.ring.vaultKeys.get(bobPersonal.id)!, note);
  o = await openAll(bob.api, bob.keys);
  const bobId = (await alice.api.adminMembers()).find((x) => x.email === bob.email)!.id;

  const { link } = await alice.api.startMemberRecovery(bobId); // allowed again: the cooldown is over
  const token = new URL(link).searchParams.get("token")!;
  const anon = new ApiClient({ baseUrl: BASE });
  assert.equal((await anon.recoveryInfo(token)).email, bob.email);
  const newSk = generateSecretKey();
  const newPw = "brand new recovered password";
  const m = await createAccountMaterial(bob.email, newPw, newSk);
  await anon.recoverySubmit({ token, salt: m.salt, iterations: m.iterations, verifier: m.verifier, keyset: m.keyset });
  // Until an administrator restores access, the new password can't sign in yet.
  await assert.rejects(
    login(new ApiClient({ baseUrl: BASE }), { email: bob.email, secretKey: newSk, password: newPw }, "e2e"),
    (e: ApiError) => e.status === 403 && e.code === "recovery",
  );

  // admin side
  const mat = await alice.api.memberRecoveryMaterial(bobId);
  const rk = await alice.api.recoveryKeys();
  const holder = await unwrapVaultKey(rk.myEncKey!, alice.keys.privateKey);
  const recPriv = await openSharedPrivateKey(holder, rk.encPrivateKey!, RECOVERY_AAD);
  const newPub = await importPublicKey(mat.publicKey);
  const grants = await Promise.all(mat.vaults.map(async (v) => ({ vaultId: v.vaultId, encVaultKey: await wrapVaultKey(await unwrapVaultKey(v.encVaultKey, recPriv), newPub) })));
  const groups = await alice.api.groups();
  const groupKeys = await Promise.all(
    mat.groupIds.flatMap((gid) => {
      const g = groups.find((x) => x.id === gid);
      return g?.myEncGroupKey ? [unwrapVaultKey(g.myEncGroupKey, alice.keys.privateKey).then(async (k) => ({ groupId: gid, encGroupKey: await wrapVaultKey(k, newPub) }))] : [];
    }),
  );
  await alice.api.completeMemberRecovery(bobId, { grants, groupKeys, recoveryKey: null });

  const back = await login(new ApiClient({ baseUrl: BASE }), { email: bob.email, secretKey: newSk, password: newPw }, "e2e");
  const o2 = await openAll(back.session && new ApiClient({ baseUrl: BASE, token: back.session.token }), back.keys);
  assert.equal(o2.items[note.id]?.title, "Bob's diary");
  assert.equal(o2.items[wifi.id]?.title, "Office Wi-Fi");
  await assert.rejects(login(new ApiClient({ baseUrl: BASE }), bob, "e2e"), (e: ApiError) => e.status === 401, "old credentials no longer work");
});

await step("single sign-on: invite → IdP → SSO sign-up with a device key → new device approved by admin via recovery key", async () => {
  const idp = await startIdp();
  try {
    await alice.api.updateSso({ enabled: true, issuer: idp.issuer, clientId: "opw", clientSecret: "s3cret", enforce: true });
    assert.equal((await alice.api.testSso()).ok, true);
    const dana = `dana-${run}@example.com`;
    const inv = await alice.api.invite({ email: dana, role: "member" });
    // Password sign-up is refused when SSO is required
    await assert.rejects(signupAccount(dana, "a password a password", { inviteToken: inv.token }), (e: ApiError) => e.code === "sso_required");

    // Browser: start → IdP → callback → /sso?mode=signup
    const b1 = cookieFetch();
    const api1 = new ApiClient({ baseUrl: BASE, fetch: b1.fetch });
    assert.equal(await ssoBrowserFlow(b1.fetch, `/api/auth/sso/start?email=${encodeURIComponent(dana)}&invite=${inv.token}`), "/sso?mode=signup");
    const pending = (await (await b1.fetch(`${BASE}/api/auth/sso/pending`)).json()) as { email: string; recoveryPublicKey: never };
    assert.equal(pending.email, dana);
    const deviceRaw = randomBytes(32);
    const { keyset, unlocked } = await createKeyset(await importAesKey(deviceRaw));
    const personal = await newVaultRecord(PERSONAL, "personal", unlocked.publicKey);
    const s = await api1.ssoSignupComplete({
      keyset,
      vault: { id: personal.record.id, encAttrs: personal.record.encAttrs, encVaultKey: personal.record.encVaultKey },
      device: { name: "Browser 1", encSymKey: keyset.encSymKey },
      recoveryEncSymKey: await wrapRaw(await rawSymKey(unlocked), await importPublicKey(pending.recoveryPublicKey)),
    });
    assert.equal(s.user.authMethod, "sso");
    await assert.rejects(login(new ApiClient({ baseUrl: BASE }), { email: dana, secretKey: generateSecretKey(), password: "x" }, "e2e"), (e) => e instanceof SsoRequiredError);
    const danaId = s.user.id;
    const m = (await alice.api.adminMembers()).find((x) => x.id === danaId)!;
    await alice.api.confirmMember(danaId, [], [{ groupId: team.id, encGroupKey: await wrapVaultKey(teamKeys.holderKey, await importPublicKey(m.publicKey!)) }]);

    // Same device later: SSO sign-in → unlock with the device key
    const b2 = cookieFetch();
    for (const [k, v] of b1.jar) if (k !== "opw_session") b2.jar.set(k, v);
    const api2 = new ApiClient({ baseUrl: BASE, fetch: b2.fetch });
    assert.equal(await ssoBrowserFlow(b2.fetch, `/api/auth/sso/start?email=${encodeURIComponent(dana)}`), "/sso?mode=signin");
    const me = await api2.me();
    const dk = await api2.deviceKey(s.deviceId);
    const sym = await decryptBytes(await importAesKey(deviceRaw), dk.encSymKey!, "OPW-SYM-KEY");
    const o = await openAll(api2, await unlockKeysetWithSymKey(sym, me.keyset));
    assert.equal(o.items[wifi.id]?.title, "Office Wi-Fi");

    // ── Browser extension handoff: the session needs both this browser's cookie and the extension's secret, once ──
    {
      const verifier = Buffer.from(randomBytes(32)).toString("base64url");
      const challenge = (await import("node:crypto")).createHash("sha256").update(verifier).digest("base64url");
      const x = cookieFetch();
      const start = `/api/auth/sso/start?email=${encodeURIComponent(dana)}&client=extension&challenge=`;
      assert.match(await ssoBrowserFlow(x.fetch, start + "short"), /^\/signin\?sso_error=/);
      assert.equal(await ssoBrowserFlow(x.fetch, start + challenge), "/sso?mode=extension");
      assert.ok(!x.jar.has("opw_session"), "the callback signs nothing in by itself");
      const handoff = x.jar.get("opw_sso_ext")!;
      const collect = (body: unknown, cookie: string | null, header = true) =>
        fetch(`${BASE}/api/auth/sso/extension`, {
          method: "POST",
          headers: { "content-type": "application/json", ...(cookie ? { cookie: `opw_sso_ext=${cookie}` } : {}), ...(header ? { "x-opw-client": "1" } : {}) },
          body: JSON.stringify(body),
        });
      assert.equal((await collect({ verifier }, null)).status, 401, "without the cookie");
      assert.equal((await collect({ verifier }, handoff, false)).status, 403, "without the client header");
      assert.equal((await collect({ verifier: "guess" }, handoff)).status, 401, "without the secret");
      const res = await collect({ verifier }, handoff);
      assert.equal(res.status, 200);
      assert.ok(!res.headers.getSetCookie().some((c) => c.startsWith("opw_session=")), "a bearer token only, no web session");
      const s = (await res.json()) as { token: string; user: { email: string } };
      assert.equal(s.user.email, dana);
      assert.equal((await new ApiClient({ baseUrl: BASE, token: s.token }).me()).user.email, dana);
      assert.equal((await collect({ verifier }, handoff)).status, 401, "single use");
      await new ApiClient({ baseUrl: BASE, token: s.token }).signout();
    }

    // ── Code-checked device linking (packages/core/src/device-link.ts) ──
    const signInNewBrowser = async () => {
      const b = cookieFetch();
      await ssoBrowserFlow(b.fetch, `/api/auth/sso/start?email=${encodeURIComponent(dana)}`);
      return new ApiClient({ baseUrl: BASE, fetch: b.fetch });
    };
    const accountKey = { symKey: sym, publicKey: me.keyset.publicKey };
    const api3 = await signInNewBrowser();
    const { id: newDevice } = await api3.registerDevice({ name: "Browser 2" });
    assert.equal((await api3.deviceKey(newDevice)).state, "pending");
    assert.equal((await api3.deviceKey(newDevice)).mine, true, "the requesting session knows the request is its own");
    assert.equal((await api2.deviceKey(newDevice)).mine, false);
    const ctx3 = { userId: danaId, deviceId: newDevice };
    // The old unauthenticated approval (wrap the account key to a public key the server hands out) is refused.
    await assert.rejects(api2.approveDevice(newDevice, "x"), (e: ApiError) => e.status === 410 && e.code === "link_required");
    await assert.rejects(alice.api.adminApproveDevice(danaId, newDevice, "x"), (e: ApiError) => e.status === 410);
    // Only a device that's already trusted can approve; the new device can't approve itself.
    await assert.rejects(api3.linkStart(newDevice, (await linkApproverStart(ctx3)).message), (e: ApiError) => e.code === "not_trusted");

    // Round 1 — a malicious server swaps in its own reply (it doesn't know the code): the approver refuses.
    let a = await linkApproverStart(ctx3);
    let round = await api2.linkStart(newDevice, a.message);
    let seen = (await api3.deviceKey(newDevice)).link!;
    assert.equal(seen.round, round.round);
    assert.deepEqual(seen.a, a.message);
    const honest1 = await linkDeviceRespond(ctx3, a.code, seen.a!);
    await assert.rejects(api2.linkReply(newDevice, seen.round, honest1.message), (e: ApiError) => e.status === 403, "only the requesting device can answer");
    await api3.linkReply(newDevice, seen.round, honest1.message);
    await assert.rejects(api3.linkReply(newDevice, seen.round, honest1.message), (e: ApiError) => e.code === "link_answered");
    const guess = generateLinkCode();
    const forged = await linkDeviceRespond(ctx3, guess === a.code ? generateLinkCode() : guess, seen.a!);
    dbRun("UPDATE device_links SET msg_b = ? WHERE device_id = ?", JSON.stringify(forged.message), newDevice);
    let st = await api2.linkStatus(newDevice);
    await assert.rejects(linkApproverFinish(a.state, st.b!, accountKey), LinkCodeMismatchError);
    round = (await api2.linkFail(newDevice, round.round))!;
    assert.equal(round.failures, 1);
    // ...and a forged approval sent to the new device doesn't open there either.
    const fakeA = await linkApproverStart(ctx3);
    const fakeFinal = await linkApproverFinish(fakeA.state, (await linkDeviceRespond(ctx3, fakeA.code, fakeA.message)).message, { symKey: randomBytes(32), publicKey: accountKey.publicKey });
    await assert.rejects(linkDeviceOpen(honest1.state, fakeFinal), LinkCodeMismatchError);

    // Round 2 — the person mistypes the code: refused, nothing sent.
    a = await linkApproverStart(ctx3);
    round = await api2.linkStart(newDevice, a.message);
    seen = (await api3.deviceKey(newDevice)).link!;
    const typo = await linkDeviceRespond(ctx3, a.code.slice(0, 5) + (a.code[5] === "A" ? "B" : "A"), seen.a!);
    await api3.linkReply(newDevice, seen.round, typo.message);
    await assert.rejects(linkApproverFinish(a.state, (await api2.linkStatus(newDevice)).b!, accountKey), LinkCodeMismatchError);
    assert.equal((await api2.linkFail(newDevice, round.round))!.failures, 2);
    // a stale answer for an earlier round is refused
    await assert.rejects(api3.linkReply(newDevice, seen.round, typo.message), (e: ApiError) => e.code === "link_expired" || e.code === "link_round");

    // Round 3 — the right code: approved; the device opens the account key and becomes trusted.
    a = await linkApproverStart(ctx3);
    round = await api2.linkStart(newDevice, a.message);
    seen = (await api3.deviceKey(newDevice)).link!;
    const good = await linkDeviceRespond(ctx3, a.code, seen.a!);
    await api3.linkReply(newDevice, seen.round, good.message);
    st = await api2.linkStatus(newDevice);
    await api2.linkConfirm(newDevice, round.round, await linkApproverFinish(a.state, st.b!, accountKey));
    const approved = await api3.deviceKey(newDevice);
    assert.equal(approved.state, "approved");
    await assert.rejects(linkDeviceOpen(honest1.state, approved.link!.final!), LinkCodeMismatchError, "an earlier round's state can't open it");
    const opened = await linkDeviceOpen(good.state, approved.link!.final!);
    assert.deepEqual(opened.symKey, sym);
    assert.equal(opened.publicKeyThumbprint, await jwkThumbprint((await api3.me()).keyset.publicKey));
    const dev3Key = randomBytes(32);
    await assert.rejects(api2.finalizeDevice(newDevice, await encryptBytes(await importAesKey(dev3Key), opened.symKey, "OPW-SYM-KEY")), (e: ApiError) => e.status === 403, "only the approved device finishes");
    await api3.finalizeDevice(newDevice, await encryptBytes(await importAesKey(dev3Key), opened.symKey, "OPW-SYM-KEY"));
    assert.equal((await api3.deviceKey(newDevice)).state, "trusted");
    const o3 = await openAll(api3, await unlockKeysetWithSymKey(opened.symKey, (await api3.me()).keyset));
    assert.equal(o3.items[wifi.id]?.title, "Office Wi-Fi");
    assert.ok(mailsTo(dana).some((m) => m.includes("Device added")), "the person is told a device was added");

    // Three failed rounds cancel a request and sign that browser out (it's told to forget it).
    const api5 = await signInNewBrowser();
    const { id: dev5 } = await api5.registerDevice({ name: "Phished browser" });
    for (let i = 0; i < 3; i++) {
      const ai = await linkApproverStart({ userId: danaId, deviceId: dev5 });
      const ri = await api2.linkStart(dev5, ai.message);
      const li = (await api5.deviceKey(dev5)).link!;
      await api5.linkReply(dev5, li.round, (await linkDeviceRespond({ userId: danaId, deviceId: dev5 }, generateLinkCode(), li.a!)).message);
      await assert.rejects(linkApproverFinish(ai.state, (await api2.linkStatus(dev5)).b!, accountKey), LinkCodeMismatchError);
      const after = await api2.linkFail(dev5, ri.round);
      assert.equal(after === null, i === 2);
    }
    await assert.rejects(api5.deviceKey(dev5), (e: ApiError) => e.status === 401 && e.code === "session_revoked" && (e.data as { wipe: boolean }).wipe === true);
    assert.ok(mailsTo(dana).some((m) => m.includes("Device request cancelled")));

    // An administrator approves with the recovery key, reading the code to the person.
    const api4 = await signInNewBrowser();
    const { id: dev4 } = await api4.registerDevice({ name: "Browser 3" });
    const pend = (await alice.api.memberDevices(danaId)).find((d) => d.id === dev4)!;
    assert.equal(pend.publicKey, null);
    const rk = await alice.api.recoveryKeys();
    const recPriv = await openSharedPrivateKey(await unwrapVaultKey(rk.myEncKey!, alice.keys.privateKey), rk.encPrivateKey!, RECOVERY_AAD);
    const adminKey = { symKey: await unwrapRaw(pend.recoveryEncSymKey!, recPriv), publicKey: pend.accountPublicKey! };
    const ctx4 = { userId: danaId, deviceId: dev4 };
    const aa = await linkApproverStart(ctx4);
    const ar = await alice.api.adminLinkStart(danaId, dev4, aa.message);
    // another approver can't take over a round in progress
    await assert.rejects(api2.linkStart(dev4, (await linkApproverStart(ctx4)).message), (e: ApiError) => e.code === "link_busy");
    const l4 = (await api4.deviceKey(dev4)).link!;
    assert.equal(l4.approver?.kind, "admin");
    const r4 = await linkDeviceRespond(ctx4, aa.code, l4.a!);
    await api4.linkReply(dev4, l4.round, r4.message);
    await alice.api.adminLinkConfirm(danaId, dev4, ar.round, await linkApproverFinish(aa.state, (await alice.api.adminLinkStatus(danaId, dev4)).b!, adminKey));
    const sym4 = (await linkDeviceOpen(r4.state, (await api4.deviceKey(dev4)).link!.final!)).symKey;
    await api4.finalizeDevice(dev4, await encryptBytes(await importAesKey(randomBytes(32)), sym4, "OPW-SYM-KEY"));
    assert.equal((await api4.deviceKey(dev4)).state, "trusted");

    // Removing a trusted device ends its sessions and tells it to forget its device key.
    await api2.removeDevice(dev4);
    await assert.rejects(api4.me(), (e: ApiError) => e.code === "session_revoked" && (e.data as { wipe: boolean }).wipe === true);

    // An identity provider answer for a different person is refused
    const b4 = cookieFetch();
    const loc = await ssoBrowserFlow(b4.fetch, `/api/auth/sso/start?email=${encodeURIComponent(alice.email)}`);
    assert.match(loc, /sso_error/);
  } finally {
    await alice.api.updateSso({ enabled: false });
    idp.close();
  }
});

await step("security keys as a second factor: register, sign in, origin/RP/challenge checks, clone detection, policy, removal needs the password", async () => {
  const kim = await signupAccount(`kim-${run}@example.com`, "kim's long passphrase here", { type: "individual" });
  const origin = new URL(BASE).origin;
  const key = new SoftwareSecurityKey(origin);
  let opts = await kim.api.securityKeyOptions();
  assert.equal(opts.rp.id, new URL(BASE).hostname);
  assert.notEqual(opts.user.id, kim.session.user.id, "the user handle isn't the user id or email");
  // a response made for another origin is refused (and uses up the challenge)
  await assert.rejects(kim.api.addSecurityKey("Evil", await new SoftwareSecurityKey("https://evil.example").create(opts)), (e: ApiError) => e.code === "webauthn_invalid");
  await assert.rejects(kim.api.addSecurityKey("Late", await key.create(opts)), (e: ApiError) => e.code === "webauthn_expired", "challenges are single use");
  opts = await kim.api.securityKeyOptions();
  const added = await kim.api.addSecurityKey("YubiKey", await key.create(opts));
  assert.equal(added.key.name, "YubiKey");
  assert.equal(added.recoveryCodes?.length, 10, "the first second factor turns two-factor on");
  assert.deepEqual((await kim.api.me()).mfa, { totp: false, securityKeys: 1 });
  assert.equal((await kim.api.securityKeyOptions()).excludeCredentials.length, 1);

  // Sign-in asks for the key; an assertion verifies once
  const c1 = clientFrom("10.77.0.1");
  const e1 = (await login(c1, kim, "e2e").catch((e) => e)) as MfaRequiredError;
  assert.ok(e1 instanceof MfaRequiredError);
  assert.deepEqual(e1.methods, { totp: false, securityKeys: 1 });
  await assert.rejects(e1.complete({ code: "123456" }), (e: ApiError) => e.code === "bad_code", "no app code without an app");
  const assertion = await key.get(await c1.mfaWebauthnOptions(e1.mfaToken));
  assert.equal((await e1.complete({ webauthn: assertion })).session.user.email, kim.email);
  const c2 = clientFrom("10.77.0.1");
  const e2 = (await login(c2, kim, "e2e").catch((e) => e)) as MfaRequiredError;
  await c2.mfaWebauthnOptions(e2.mfaToken);
  await assert.rejects(e2.complete({ webauthn: assertion }), (e: ApiError) => e.code === "bad_code", "an old assertion doesn't answer a new challenge");
  // a key whose counter goes backwards (a clone) is refused and the person is emailed
  const c3 = clientFrom("10.77.0.1");
  const e3 = (await login(c3, kim, "e2e").catch((e) => e)) as MfaRequiredError;
  await assert.rejects(e3.complete({ webauthn: await key.get(await c3.mfaWebauthnOptions(e3.mfaToken), 0) }), (e: ApiError) => e.code === "bad_code");
  assert.match(lastMail(kim.email), /may have been copied|counter went backwards/);
  // an unregistered key is refused
  const c4 = clientFrom("10.77.0.1");
  const e4 = (await login(c4, kim, "e2e").catch((e) => e)) as MfaRequiredError;
  const stranger = new SoftwareSecurityKey(origin);
  const strangerId = (await stranger.create({ ...opts, excludeCredentials: [] })).id;
  const fakeOpts = await c4.mfaWebauthnOptions(e4.mfaToken);
  await assert.rejects(e4.complete({ webauthn: await stranger.get({ ...fakeOpts, allowCredentials: [{ type: "public-key", id: strangerId }] }) }), (e: ApiError) => e.code === "bad_code");
  // two-factor recovery codes still work
  const e5 = (await login(clientFrom("10.77.0.1"), kim, "e2e").catch((e) => e)) as MfaRequiredError;
  assert.equal((await e5.complete({ recoveryCode: added.recoveryCodes![0] })).session.user.email, kim.email);
  // with only security keys, new 2FA recovery codes need the password
  assert.equal((await kim.api.mfaRecoveryCodes({ proof: (await srpAuthenticate(kim.api, kim)).proof })).recoveryCodes.length, 10);

  // "Require two-factor" is satisfied by a security key; the last one can't be removed while it's required
  await kim.api.updatePolicies({ requireTwoFactor: true });
  assert.equal((await kim.api.me()).mfaSetupRequired, false);
  assert.ok(await kim.api.sync());
  const keyId = (await kim.api.securityKeys())[0].id;
  await assert.rejects(kim.api.removeSecurityKey(keyId, (await srpAuthenticate(kim.api, kim)).proof), (e: ApiError) => e.code === "policy");
  await kim.api.updatePolicies({ requireTwoFactor: false });
  await assert.rejects(kim.api.removeSecurityKey(keyId, (await srpAuthenticate(kim.api, { ...kim, password: "wrong wrong wrong" })).proof), (e: ApiError) => e.status === 401);
  await kim.api.renameSecurityKey(keyId, "Old key");
  await kim.api.removeSecurityKey(keyId, (await srpAuthenticate(kim.api, kim)).proof);
  assert.deepEqual((await kim.api.me()).mfa, { totp: false, securityKeys: 0 });
  assert.equal((await login(clientFrom("10.77.0.1"), kim, "e2e")).session.user.mfaEnabled, false, "removing the last key turned two-factor off");
});

await step("Travel Mode off with only a security key: the key (or a two-factor recovery code) confirms it; replays are refused", async () => {
  const lee = await signupAccount(`lee-${run}@example.com`, "lee's long passphrase here", { type: "individual" });
  const key = new SoftwareSecurityKey(new URL(BASE).origin);
  const added = await lee.api.addSecurityKey("Key", await key.create(await lee.api.securityKeyOptions()));
  const proof = async () => (await srpAuthenticate(lee.api, lee)).proof;
  await lee.api.updateMe({ travelMode: true });
  await assert.rejects(lee.api.updateMe({ travelMode: false, proof: await proof() }), (e: ApiError) => e.code === "mfa_required", "the password alone isn't enough");
  const assertion = await key.get(await lee.api.travelSecurityKeyOptions());
  assert.equal((await lee.api.updateMe({ travelMode: false, proof: await proof(), webauthn: assertion })).travelMode, false);
  await lee.api.updateMe({ travelMode: true });
  await assert.rejects(lee.api.updateMe({ travelMode: false, proof: await proof(), webauthn: assertion }), (e: ApiError) => e.code === "mfa_invalid", "an old assertion doesn't answer a new challenge");
  assert.equal((await lee.api.updateMe({ travelMode: false, proof: await proof(), otp: added.recoveryCodes![0] })).travelMode, false, "a two-factor recovery code works");
  // without any second factor, the password alone turns it off (as before)
  const ned = await signupAccount(`ned-${run}@example.com`, "ned's long passphrase here", { type: "individual" });
  await ned.api.updateMe({ travelMode: true });
  assert.equal((await ned.api.updateMe({ travelMode: false, proof: (await srpAuthenticate(ned.api, ned)).proof })).travelMode, false);
});

await step("recovery codes (individual accounts): set up with the password; recover with code + email (+ 2FA) → new password and Secret Key; abuse rules", async () => {
  const rita = await signupAccount(`rita-${run}@example.com`, "rita's first passphrase", { type: "individual" });
  const anon = () => clientFrom("10.77.0.2");
  const setRecent = (ms: number) => dbRun("UPDATE users SET last_auth_at = ? WHERE email = ?", Date.now() - ms, rita.email);
  const unlock = () => dbRun("UPDATE recovery_codes SET aborted_at = NULL WHERE user_id = ?", rita.session.user.id);
  const emailCode = () => lastMail(rita.email).match(/^\d{6}$/m)?.[0] ?? "";

  // team accounts keep administrator recovery
  assert.equal((await alice.api.recoveryCode()).available, false);
  const teamCode = await createRecoveryCode(alice.keys.symKey);
  await assert.rejects(alice.api.setRecoveryCode({ proof: (await srpAuthenticate(alice.api, alice)).proof, delayHours: 0, ...teamCode.setup }), (e: ApiError) => e.status === 403);

  // setting one up needs the account password
  const { code, setup } = await createRecoveryCode(rita.keys.symKey);
  await assert.rejects(rita.api.setRecoveryCode({ proof: (await srpAuthenticate(rita.api, { ...rita, password: "not the password" })).proof, delayHours: 0, ...setup }), (e: ApiError) => e.status === 401);
  await rita.api.setRecoveryCode({ proof: (await srpAuthenticate(rita.api, rita)).proof, delayHours: 0, ...setup });
  assert.ok((await rita.api.recoveryCode()).code);
  assert.match(lastMail(rita.email), /recovery code was just created/i);
  const keys = await deriveRecoveryCodeKeys(await parseRecoveryCode(code));
  // another device stays signed in, keeping its credential stamp
  const phone = await login(anon(), rita, "rita's phone");
  assert.ok(phone.session.credentialStamp);

  // refused right after the person signed in
  await assert.rejects(anon().recoveryCodeStart({ email: rita.email, codeId: keys.id }), (e: ApiError) => e.code === "recently_signed_in");
  setRecent(2 * 3600_000);
  // a code that doesn't match gets the same answer and sends nothing (no way to probe for codes or accounts)
  const before = mailsTo(rita.email).length;
  const fake = await anon().recoveryCodeStart({ email: rita.email, codeId: (await deriveRecoveryCodeKeys(randomBytes(32))).id });
  assert.ok(fake.attemptId && fake.B);
  assert.equal(mailsTo(rita.email).length, before);
  await assert.rejects(anon().recoveryCodeVerify({ attemptId: fake.attemptId, emailCode: "000000", A: "1", M1: "1" }), (e: ApiError) => e.code === "recovery_expired");

  // guessing the emailed code: 5 wrong tries lock the recovery code for 24 hours
  const g = await anon().recoveryCodeStart({ email: rita.email, codeId: keys.id });
  const gp = await srpClientProof(keys.authKey, g.B);
  const right = emailCode();
  for (let i = 0; i < 4; i++) await assert.rejects(anon().recoveryCodeVerify({ attemptId: g.attemptId, emailCode: right === "111111" ? "222222" : "111111", A: gp.A, M1: gp.M1 }), (e: ApiError) => e.code === "code_invalid");
  await assert.rejects(anon().recoveryCodeVerify({ attemptId: g.attemptId, emailCode: "000001", A: gp.A, M1: gp.M1 }), (e: ApiError) => e.code === "recovery_code_locked");
  await assert.rejects(anon().recoveryCodeStart({ email: rita.email, codeId: keys.id }), (e: ApiError) => e.code === "recovery_code_locked");
  unlock();

  // signing in while a recovery is in progress cancels it, emails the person and locks the code
  const c = await anon().recoveryCodeStart({ email: rita.email, codeId: keys.id });
  const cCode = emailCode();
  await login(anon(), rita, "rita's laptop");
  assert.ok(mailsTo(rita.email).some((m) => /recovery was cancelled/i.test(m)));
  const cp = await srpClientProof(keys.authKey, c.B);
  await assert.rejects(anon().recoveryCodeVerify({ attemptId: c.attemptId, emailCode: cCode, A: cp.A, M1: cp.M1 }), (e: ApiError) => e.code === "recovery_expired");
  setRecent(2 * 3600_000);
  await assert.rejects(anon().recoveryCodeStart({ email: rita.email, codeId: keys.id }), (e: ApiError) => e.code === "recovery_code_locked");
  unlock();

  // a delay: the recovery waits (any sign-in would cancel it), then finishes
  await rita.api.setRecoveryCode({ proof: (await srpAuthenticate(rita.api, rita)).proof, delayHours: 24, ...setup });
  setRecent(2 * 3600_000);
  const w = await anon().recoveryCodeStart({ email: rita.email, codeId: keys.id });
  const wp = await srpClientProof(keys.authKey, w.B);
  const wr = await anon().recoveryCodeVerify({ attemptId: w.attemptId, emailCode: emailCode(), A: wp.A, M1: wp.M1 });
  assert.ok("waiting" in wr && wr.readyAt > Date.now() + 23 * 3600_000);
  assert.equal(wr.M2, wp.M2, "the server proved it knows the code's verifier");
  dbRun("UPDATE recovery_code_attempts SET ready_at = ? WHERE id = ?", Date.now() - 1000, w.attemptId);

  // with two-factor on, recovery needs the second factor too
  const otp = parseOtp((await rita.api.mfaSetup()).uri)!;
  const twoFactorCodes = (await rita.api.mfaEnable((await totp(otp)).code)).recoveryCodes;
  setRecent(2 * 3600_000);
  const r = await anon().recoveryCodeStart({ email: rita.email, codeId: keys.id });
  const rp = await srpClientProof(keys.authKey, r.B);
  const rv = await anon().recoveryCodeVerify({ attemptId: r.attemptId, emailCode: emailCode(), A: rp.A, M1: rp.M1 });
  assert.equal(rv.M2, rp.M2);
  assert.ok("mfaRequired" in rv && rv.mfaRequired && rv.methods.totp);
  // the recovery's two-factor token can't be used to sign in (or the other way round)
  await assert.rejects(anon().mfaVerify({ mfaToken: rv.mfaToken, code: (await totp(otp, Date.now() + 30_000)).code }), (e: ApiError) => e.code === "mfa_expired");
  await assert.rejects(anon().recoveryCodeMfa({ attemptId: r.attemptId, mfaToken: rv.mfaToken, code: "000000" }), (e: ApiError) => e.code === "bad_code");
  const ready = await anon().recoveryCodeMfa({ attemptId: r.attemptId, mfaToken: rv.mfaToken, code: (await totp(otp, Date.now() + 30_000)).code });
  const symRaw = await openRecoveryCodeSymKey(keys, ready.encSymKey);
  assert.deepEqual(symRaw, await rawSymKey(rita.keys));
  const newSk = generateSecretKey();
  const fresh = await passwordMaterial(rita.email, "rita's brand new passphrase", newSk);
  const done = { attemptId: r.attemptId, salt: fresh.salt, iterations: fresh.iterations, verifier: fresh.verifier, encSymKey: await encryptBytes(fresh.encKey, symRaw, "OPW-SYM-KEY"), deviceName: "recovered" };
  await assert.rejects(anon().recoveryCodeComplete({ ...done, token: "nope" }), (e: ApiError) => e.code === "recovery_expired");
  const session = await anon().recoveryCodeComplete({ ...done, token: ready.token });
  assert.equal(session.user.email, rita.email);
  await assert.rejects(anon().recoveryCodeComplete({ ...done, token: ready.token }), (e: ApiError) => e.code === "recovery_expired", "single use");

  // every other device was signed out, with a reason; an out-of-date device is told what changed
  await assert.rejects(new ApiClient({ baseUrl: BASE, token: phone.session.token }).sync(), (e: ApiError) => e.code === "session_revoked" && (e.data as { reason: string }).reason === "recovered");
  await assert.rejects(login(anon(), { ...rita, stamp: phone.session.credentialStamp }, "rita's phone"), (e) => e instanceof CredentialsChangedError && e.kind === "recovery");
  await assert.rejects(login(anon(), rita, "old details"), (e: ApiError) => e.status === 401);
  // the new password + Secret Key work (with two-factor), and the vault is intact
  const e = (await login(anon(), { email: rita.email, secretKey: newSk, password: "rita's brand new passphrase" }, "e2e").catch((x) => x)) as MfaRequiredError;
  assert.ok(e instanceof MfaRequiredError);
  const back = await e.complete({ recoveryCode: twoFactorCodes[0] });
  const o = await openAll(new ApiClient({ baseUrl: BASE, token: back.session.token }), back.keys);
  assert.ok(o.vaults.some((v) => v.id === rita.personalVaultId));
  assert.ok(mailsTo(rita.email).some((m) => m.includes("recovered with your recovery code")));
  assert.ok((await new ApiClient({ baseUrl: BASE, token: back.session.token }).recoveryCode()).code?.lastUsedAt, "the code still works, and its use is recorded");
});

await step("Secret Key regeneration and device removal: other devices are signed out with a reason and told to forget the account", async () => {
  const sam = await signupAccount(`sam-${run}@example.com`, "sam's long passphrase here", { type: "individual" });
  const laptop = await login(clientFrom("10.77.0.3"), sam, "laptop");
  const phone = await login(clientFrom("10.77.0.3"), sam, "phone");
  const laptopApi = new ApiClient({ baseUrl: BASE, token: laptop.session.token });
  const phoneApi = new ApiClient({ baseUrl: BASE, token: phone.session.token });

  // "Remove this device": its next contact (a request, or a sign-in carrying its old token) tells it to wipe
  const ph = (await sam.api.sessions()).find((x) => x.deviceName === "phone")!;
  const self = (await sam.api.sessions()).find((x) => x.current)!;
  await assert.rejects(sam.api.revokeSession(self.id, true), (e: ApiError) => e.code === "current_device");
  await sam.api.revokeSession(ph.id, true);
  const wiped = (e: ApiError) => e.status === 401 && e.code === "session_revoked" && (e.data as { wipe: boolean; reason: string }).wipe && (e.data as { reason: string }).reason === "device_removed";
  await assert.rejects(phoneApi.sync(), wiped);
  await assert.rejects(phoneApi.srpStart(sam.email), wiped);
  await phoneApi.signout(); // the device heard; its notice is cleared
  await assert.rejects(phoneApi.sync(), (e: ApiError) => e.code === "unauthorized");

  // regenerating needs a fresh proof of the password
  const me = await sam.api.me();
  const newSk = generateSecretKey();
  const fresh = await passwordMaterial(sam.email, sam.password, newSk);
  const bad = await srpAuthenticate(sam.api, { ...sam, password: "wrong wrong wrong" });
  await assert.rejects(sam.api.regenerateSecretKey({ proof: bad.proof, salt: fresh.salt, iterations: fresh.iterations, verifier: fresh.verifier, encSymKey: me.keyset.encSymKey }), (e: ApiError) => e.status === 401);
  const a = await srpAuthenticate(sam.api, sam);
  const r = await sam.api.regenerateSecretKey({ proof: a.proof, salt: fresh.salt, iterations: fresh.iterations, verifier: fresh.verifier, encSymKey: await rewrapSymKey(a.encKey, fresh.encKey, me.keyset) });
  assert.ok(r.credentialStamp && r.credentialStamp !== sam.session.credentialStamp);
  assert.ok(await sam.api.sync(), "this device stays signed in");
  assert.match(lastMail(sam.email), /Secret Key was just replaced/);

  // the laptop was signed out with a reason; its old Secret Key is reported as replaced (not "wrong password")
  await assert.rejects(laptopApi.sync(), (e: ApiError) => e.code === "session_revoked" && (e.data as { reason: string }).reason === "secret_key_changed");
  await assert.rejects(login(clientFrom("10.77.0.3"), { ...sam, stamp: laptop.session.credentialStamp }, "laptop"), (e) => e instanceof CredentialsChangedError && e.kind === "secret_key");
  // without a stamp from this account (anyone else), nothing is revealed
  assert.equal((await clientFrom("10.77.0.3").srpStart(sam.email, "not-a-stamp-of-this-account")).credentialsChanged, undefined);
  await assert.rejects(login(clientFrom("10.77.0.3"), sam, "old"), (e: ApiError) => e.status === 401);
  const ok = await login(clientFrom("10.77.0.3"), { ...sam, secretKey: newSk, stamp: r.credentialStamp }, "laptop again");
  const o = await openAll(new ApiClient({ baseUrl: BASE, token: ok.session.token }), ok.keys);
  assert.ok(o.vaults.some((v) => v.id === sam.personalVaultId), "same keys: vaults open as before");

  // a password change later: a device with the stamp from before is told the password changed only when its guess fails
  const a2 = await srpAuthenticate(sam.api, { ...sam, secretKey: newSk });
  const fresh2 = await passwordMaterial(sam.email, "sam's second passphrase", newSk);
  const pc = await sam.api.changePassword({ proof: a2.proof, salt: fresh2.salt, iterations: fresh2.iterations, verifier: fresh2.verifier, encSymKey: await rewrapSymKey(a2.encKey, fresh2.encKey, (await sam.api.me()).keyset) });
  assert.ok(pc?.credentialStamp);
  await assert.rejects(login(clientFrom("10.77.0.3"), { ...sam, secretKey: newSk, stamp: r.credentialStamp }, "x"), (e) => e instanceof CredentialsChangedError && e.kind === "password");
  assert.ok(await login(clientFrom("10.77.0.3"), { email: sam.email, secretKey: newSk, password: "sam's second passphrase", stamp: r.credentialStamp }, "y"), "the new password works with the old stamp");
});

await step("service accounts sign in with SRP", async () => {
  const email = `svc-ci-${run}@service.openpassword.local`;
  const sk = generateSecretKey();
  const pw = randomBytes(24).toString();
  const m = await createAccountMaterial(email, pw, sk);
  const sa = await alice.api.createServiceAccount({ name: "CI", email, salt: m.salt, iterations: m.iterations, verifier: m.verifier, keyset: m.keyset });
  await alice.api.grantVault(shared.record.id, { userId: sa.id, permission: "view", encVaultKey: await wrapVaultKey(shared.key, m.keys.publicKey) });
  const l = await login(new ApiClient({ baseUrl: BASE }), { email, secretKey: sk, password: pw }, "ci");
  const o = await openAll(new ApiClient({ baseUrl: BASE, token: l.session.token }), l.keys);
  assert.equal(o.items[wifi.id]?.title, "Office Wi-Fi");
});

await step("change password needs a fresh SRP proof; old password stops working", async () => {
  const a = await srpAuthenticate(alice.api, alice);
  const fresh = await passwordMaterial(alice.email, "a brand new account password", alice.secretKey);
  const me = await alice.api.me();
  const bad = await srpAuthenticate(alice.api, { ...alice, password: "wrong wrong" });
  await assert.rejects(alice.api.changePassword({ proof: bad.proof, salt: fresh.salt, iterations: fresh.iterations, verifier: fresh.verifier, encSymKey: me.keyset.encSymKey }), (e: ApiError) => e.status === 401);
  await alice.api.changePassword({ proof: a.proof, salt: fresh.salt, iterations: fresh.iterations, verifier: fresh.verifier, encSymKey: await rewrapSymKey(a.encKey, fresh.encKey, me.keyset) });
  const err = await login(new ApiClient({ baseUrl: BASE }), alice, "e2e").catch((e) => e);
  assert.ok(err instanceof ApiError && err.status === 401);
  const ok = (await login(new ApiClient({ baseUrl: BASE }), { ...alice, password: "a brand new account password" }, "e2e").catch((e) => e)) as MfaRequiredError;
  assert.ok(ok instanceof MfaRequiredError, "alice has 2FA on now");
});

await step("Content-Security-Policy: every page and response; inline scripts by nonce or hash; Trusted Types; violation reports", async () => {
  const nonces = new Set<string>();
  const pages = ["/app", "/signin", "/signup", "/admin", "/admin/people", "/recover", "/share", `/share/${newId()}`, "/sso"];
  for (const p of pages) {
    const res = await fetch(BASE + p);
    assert.equal(res.status, 200, p);
    const csp = res.headers.get("content-security-policy") ?? "";
    const d = new Map(csp.split(";").map((x) => x.trim().split(/\s+/)).map(([k, ...v]) => [k, v] as const));
    assert.deepEqual(d.get("default-src"), ["'none'"], p);
    assert.deepEqual(d.get("object-src"), ["'none'"]);
    assert.deepEqual(d.get("base-uri"), ["'none'"]);
    assert.deepEqual(d.get("frame-ancestors"), ["'none'"]);
    assert.deepEqual(d.get("form-action"), ["'self'"]);
    assert.deepEqual(d.get("script-src-attr"), ["'none'"]);
    assert.deepEqual(d.get("connect-src"), ["'self'", "https://api.pwnedpasswords.com"]);
    assert.deepEqual(d.get("worker-src"), ["'self'"]);
    const scriptSrc = d.get("script-src")!;
    assert.ok(scriptSrc.includes("'self'"));
    assert.ok(!scriptSrc.includes("'strict-dynamic'"), `${p}: scripts only from this origin`);
    assert.deepEqual(d.get("require-trusted-types-for"), ["'script'"], `${p}: Trusted Types enforced`);
    assert.deepEqual(d.get("trusted-types"), ["default", "opw-print", "nextjs"]);
    const nonce = /^'nonce-([A-Za-z0-9+/=]{20,})'$/.exec(scriptSrc.find((x) => x.startsWith("'nonce-")) ?? "")?.[1];
    assert.ok(nonce && !nonces.has(nonce), `${p}: a fresh nonce for every response`);
    nonces.add(nonce);
    for (const bad of ["'unsafe-inline'", "'unsafe-eval'", "*", "data:", "blob:", "http:", "https:"]) assert.ok(!scriptSrc.includes(bad), `${p}: script-src has ${bad}`);
    assert.ok(!(d.get("style-src-elem") ?? []).includes("'unsafe-inline'"));
    assert.equal(res.headers.get("cross-origin-opener-policy"), "same-origin");
    assert.equal(res.headers.get("x-content-type-options"), "nosniff");
    // what the browser will run: script files with SRI where Next.js has a hash; inline scripts either Next.js's, with
    // this response's nonce, or the app's own two (Trusted Types policy, theme), by hash
    const html = await res.text();
    let hashed = 0;
    for (const [, attrs, code] of html.matchAll(/<script(?![^>]*\bsrc=)([^>]*)>([\s\S]*?)<\/script>/g)) {
      if (attrs.includes(` nonce="${nonce}"`)) continue;
      const h = `'sha256-${crypto.createHash("sha256").update(code).digest("base64")}'`;
      assert.ok(scriptSrc.includes(h), `${p}: inline script not allowed by the CSP: ${code.slice(0, 80)}`);
      hashed++;
    }
    assert.equal(hashed, 2, `${p}: the Trusted Types policy and the theme script`);
    assert.ok([...html.matchAll(/ nonce="([^"]*)"/g)].every((m) => m[1] === nonce), `${p}: no nonce but this response's`);
    assert.ok(!/\son[a-z]+="/i.test(html), `${p}: no inline event handlers`);
    for (const st of html.matchAll(/<style[^>]*>([\s\S]*?)<\/style>/g)) {
      const h = `'sha256-${crypto.createHash("sha256").update(st[1]).digest("base64")}'`;
      assert.ok((d.get("style-src-elem") ?? []).includes(h), `${p}: inline <style> not allowed`);
    }
    assert.ok(/<script[^>]+src="\/_next\/static\/[^"]+"[^>]*integrity="sha384-/.test(html), `${p}: script files carry SRI hashes`);
  }
  // API responses and static files carry the policy too
  for (const p of ["/api/health", "/sw.js", "/manifest.webmanifest"]) assert.match((await fetch(BASE + p)).headers.get("content-security-policy") ?? "", /default-src 'none'/, p);
  // security.txt: only what SECURITY_CONTACT configures, never a placeholder
  const txt = await fetch(`${BASE}/.well-known/security.txt`);
  if (txt.status === 200) assert.doesNotMatch(await txt.text(), /example\.com/);
  else assert.equal(txt.status, 404);

  // violation reports: accepted, rate limited, nothing secret logged (see src/app/api/csp-report/route.ts)
  const report = (body: unknown, type = "application/csp-report", ip = "203.0.113.7") =>
    fetch(`${BASE}/api/csp-report`, { method: "POST", headers: { "content-type": type, "x-forwarded-for": ip }, body: JSON.stringify(body) });
  const v = { "csp-report": { "document-uri": `${BASE}/share/abc?x=1`, "blocked-uri": "https://evil.example/x.js?secret=1", "effective-directive": "script-src-elem", disposition: "enforce" } };
  assert.equal((await report(v)).status, 204);
  assert.equal((await report([{ type: "csp-violation", body: { documentURL: `${BASE}/app`, blockedURL: "inline", effectiveDirective: "script-src-elem" } }], "application/reports+json")).status, 204);
  assert.equal((await report(v, "text/plain")).status, 415);
  assert.equal((await fetch(`${BASE}/api/csp-report`, { method: "POST", headers: { "content-type": "application/csp-report", "x-forwarded-for": "203.0.113.7" }, body: "x".repeat(20_000) })).status, 413);
  let limited = false;
  for (let i = 0; i < 25 && !limited; i++) limited = (await report(v, "application/csp-report", "203.0.113.8")).status === 429;
  assert.ok(limited, "reports are rate limited per client");
});

await step("activity log covers the new events; CSRF protection", async () => {
  const log = await alice.api.activity({ limit: 200 });
  for (const a of ["account.create", "signin", "signin.failed", "member.invite", "member.join", "member.confirm", "group.create", "group.keys", "vault.grant_group", "mfa.enable", "mfa.reset", "travel.on", "vault.travel_safe", "recovery.setup", "recovery.start", "recovery.complete", "sso.update", "device.request", "device.approve_admin", "device.approve", "device.link.start", "device.link.failed", "device.link.locked", "device.link.complete", "item.share", "share.view"]) {
    assert.ok(log.some((l) => l.action === a), `activity has ${a}`);
  }
  assert.equal((await fetch(`${BASE}/api/auth/signout`, { method: "POST" })).status, 403);
});

console.log(`\n${passed} passed`);

// The vault model — 12 vault permissions, guests, collections, related items, attachment lifecycle, Events API —
// runs next against the same server, with accounts of its own (tests/vault-model.e2e.ts; it reads the same arguments).
await import("./vault-model.e2e.ts");

// Account passkeys and Duo (tests/passkey-duo.e2e.ts; the Duo steps need OPENPASSWORD_TEST_DUO_ALLOW_HTTP=1 on the server).
await import("./passkey-duo.e2e.ts");
