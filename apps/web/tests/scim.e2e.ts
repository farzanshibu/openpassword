/**
 * SCIM provisioning end to end (docs/scim.md): a mock identity provider drives /scim/v2 the way Okta and Entra ID
 * do, and a real `opw scim-bridge` process confirms people, who then decrypt a shared vault with their own keys.
 *
 *   node --experimental-strip-types --no-warnings tests/scim.e2e.ts http://localhost:3000 [path/to/.data]
 *
 * The server needs no SMTP_URL (emails are read from the data directory's outbox).
 */
import assert from "node:assert/strict";
import { spawn, type ChildProcess } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";
import { fileURLToPath } from "node:url";
import {
  ApiClient,
  ApiError,
  KeyRing,
  applySync,
  createAccountMaterial,
  createSharedKeypair,
  encryptItem,
  generateSecretKey,
  groupAad,
  importPublicKey,
  login,
  newId,
  newItem,
  newVaultRecord,
  toB64Url,
  unwrapVaultKey,
  utf8,
  wrapVaultKey,
  type UnlockedKeyset,
} from "@openpassword/core";

const BASE = (process.argv[2] ?? "http://localhost:3000").replace(/\/$/, "");
const DATA = process.argv[3] ?? path.join(process.cwd(), ".data");
const CLI = path.join(path.dirname(fileURLToPath(import.meta.url)), "../../cli/src/main.ts");
const TMP = fs.mkdtempSync(path.join(os.tmpdir(), "opw-scim-e2e-"));
const run = Date.now().toString(36);
const PERSONAL = { name: "Personal", description: "", icon: "personal" as const, color: "#4f7cff" };
let passed = 0;
const step = async (name: string, fn: () => Promise<void>) => {
  await fn();
  passed++;
  console.log(`  ✓ ${name}`);
};

let nextIp = 1;
/** An API client with its own address, so the run doesn't trip per-IP sign-up and sign-in limits. */
function client(token: string | null = null) {
  const ip = `10.77.${Math.floor(Math.random() * 250)}.${nextIp++ % 250}`;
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

const status = (code: number) => (e: unknown) => {
  assert.ok(e instanceof ApiError, String(e));
  assert.equal(e.status, code, e.message);
  return true;
};

function mailsTo(to: string): string[] {
  const dir = path.join(DATA, "outbox");
  return fs.readdirSync(dir).filter((f) => f.includes(to.replace(/[^a-z0-9@.]/gi, "_"))).sort().map((f) => fs.readFileSync(path.join(dir, f), "utf8"));
}

function inviteTokenFor(email: string): string {
  const token = mailsTo(email).at(-1)?.match(/invite=([A-Za-z0-9_-]+)/)?.[1];
  assert.ok(token, `invitation emailed to ${email}`);
  return token;
}

function dbRun(sql: string, ...params: (string | number | null)[]) {
  const db = new DatabaseSync(path.join(DATA, "openpassword.db"), { timeout: 5000 });
  try {
    return db.prepare(sql).run(...params);
  } finally {
    db.close();
  }
}

async function signup(email: string, password: string, inviteToken?: string) {
  const api = client();
  let emailToken: string | undefined;
  if (!inviteToken) {
    const { verificationId } = await api.signupEmail(email);
    const code = mailsTo(email).at(-1)!.match(/^\d{6}$/m)![0];
    emailToken = (await api.signupEmailVerify(verificationId, code)).emailToken;
  }
  const secretKey = generateSecretKey();
  const m = await createAccountMaterial(email, password, secretKey);
  const personal = await newVaultRecord(PERSONAL, "personal", m.keys.publicKey);
  const s = await api.signup({
    account: inviteToken ? undefined : { name: `Scim ${run}`, type: "business" },
    inviteToken,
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
  return { api, email, password, secretKey, id: s.user.id, session: s, keys: m.keys as UnlockedKeyset };
}
type Person = Awaited<ReturnType<typeof signup>>;

/** Item titles the person can decrypt, by syncing with their own keys. */
async function titles(p: Person): Promise<string[]> {
  const r = await p.api.sync();
  const st = await applySync(new KeyRing(p.keys), r, {}, true);
  return Object.values(st.items).map((i) => i.title);
}

async function until<T>(what: string, fn: () => Promise<T | null | undefined | false>, ms = 45_000): Promise<T> {
  const deadline = Date.now() + ms;
  for (;;) {
    const v = await fn();
    if (v) return v;
    if (Date.now() > deadline) throw new Error(`timed out waiting for ${what}\n${bridgeLog}`);
    await new Promise((r) => setTimeout(r, 300));
  }
}

// ───────────────────────────── the mock identity provider ─────────────────────────────

// eslint-disable-next-line @typescript-eslint/no-explicit-any
type Scim = any;
const PATCH_OP = "urn:ietf:params:scim:api:messages:2.0:PatchOp";

function identityProvider(token: string) {
  const request = async (method: string, p: string, body?: unknown, raw?: string): Promise<{ status: number; body: Scim; headers: Headers }> => {
    const res = await fetch(BASE + p, {
      method,
      headers: { ...(token ? { authorization: `Bearer ${token}` } : {}), ...(body !== undefined || raw !== undefined ? { "content-type": "application/scim+json" } : {}) },
      body: raw ?? (body !== undefined ? JSON.stringify(body) : undefined),
    });
    const text = await res.text();
    return { status: res.status, body: text ? JSON.parse(text) : null, headers: res.headers };
  };
  const findBy = async (kind: "Users" | "Groups", attr: string, value: string) => {
    const r = await request("GET", `/scim/v2/${kind}?filter=${encodeURIComponent(`${attr} eq "${value}"`)}&startIndex=1&count=100`);
    assert.equal(r.status, 200);
    return r.body.Resources as Scim[];
  };
  return {
    request,
    findBy,
    createUser: (email: string, extra: Record<string, unknown> = {}) =>
      request("POST", "/scim/v2/Users", {
        schemas: ["urn:ietf:params:scim:schemas:core:2.0:User"],
        userName: email,
        name: { givenName: email.split("@")[0], familyName: "Example" },
        emails: [{ primary: true, value: email, type: "work" }],
        externalId: "ext-" + email,
        active: true,
        ...extra,
      }),
    patch: (p: string, ...Operations: unknown[]) => request("PATCH", p, { schemas: [PATCH_OP], Operations }),
    createGroup: (displayName: string, members: string[] = []) =>
      request("POST", "/scim/v2/Groups", { schemas: ["urn:ietf:params:scim:schemas:core:2.0:Group"], displayName, externalId: "ext-" + displayName, members: members.map((value) => ({ value })) }),
    memberIds: async (groupId: string) => ((await request("GET", `/scim/v2/Groups/${groupId}`)).body.members as { value: string }[]).map((m) => m.value).sort(),
  };
}

// ───────────────────────────── the bridge process ─────────────────────────────

let bridge: ChildProcess | null = null;
let bridgeLog = "";
let bridgeUrl = "";

async function startBridge(serviceToken: string) {
  const child: ChildProcess = spawn(process.execPath, ["--experimental-strip-types", "--no-warnings", CLI, "scim-bridge", "--interval", "10", "--port", "0"], {
    env: { ...process.env, HOME: TMP, OPENPASSWORD_CONFIG_DIR: path.join(TMP, "config"), OPENPASSWORD_SERVICE_ACCOUNT_TOKEN: serviceToken },
    stdio: ["ignore", "pipe", "pipe"],
  });
  bridge = child;
  child.stderr!.setEncoding("utf8").on("data", (d) => (bridgeLog += d));
  bridgeUrl = await new Promise<string>((resolve, reject) => {
    let buf = "";
    child.stdout!.setEncoding("utf8").on("data", (d) => {
      buf += d;
      const m = /^(http:\/\/\S+)$/m.exec(buf);
      if (m) resolve(m[1]);
    });
    child.on("close", (c) => reject(new Error(`bridge exited ${c}: ${bridgeLog}`)));
  });
}

async function stopBridge() {
  const child = bridge;
  bridge = null;
  if (!child || child.exitCode !== null) return;
  const closed = new Promise((r) => child.on("close", r));
  child.kill("SIGTERM");
  assert.equal(await closed, 0, "the bridge exits cleanly");
}

process.on("exit", () => {
  bridge?.kill("SIGKILL");
  fs.rmSync(TMP, { recursive: true, force: true });
});

// ───────────────────────────── the account ─────────────────────────────

console.log(`OpenPassword SCIM e2e against ${BASE}`);
const domain = `scim-${run}.example.com`;
const owner = await signup(`owner@${domain}`, "correct horse battery staple");

async function sharedVault(name: string, itemTitle: string) {
  const v = await newVaultRecord({ name, description: "", icon: "home", color: "#30a46c" }, "shared", owner.keys.publicKey);
  await owner.api.createVault(v.record);
  const item = newItem("SECURE_NOTE", v.record.id, owner.id);
  item.title = itemTitle;
  await owner.api.putItem(item.id, { vaultId: item.vaultId, ...(await encryptItem(v.key, item)), baseVersion: item.version });
  return { id: v.record.id, key: v.key };
}
const engVault = await sharedVault("Engineering", "Deploy key");
const opsVault = await sharedVault("Operations", "Router password");

/** An owner gives a group (already keyed by the bridge) access to a vault. */
async function grantGroup(vault: { id: string; key: CryptoKey }, groupId: string) {
  const g = (await owner.api.groups()).find((x) => x.id === groupId)!;
  await owner.api.grantVaultGroup(vault.id, { groupId, permission: "view", encVaultKey: await wrapVaultKey(vault.key, await importPublicKey(g.publicKey!)) });
}

const { token: scimToken, id: scimTokenId } = await owner.api.createScimToken({ expiresInDays: 30 });
const idp = identityProvider(scimToken);

await step("tokens: required, hashed at rest, and no good for anything but /scim", async () => {
  assert.match(scimToken, /^opwscim_[A-Za-z0-9_-]{43}$/);
  const stored = new DatabaseSync(path.join(DATA, "openpassword.db"), { timeout: 5000 });
  assert.ok(!JSON.stringify(stored.prepare("SELECT * FROM scim_tokens").all()).includes(scimToken.slice("opwscim_".length)));
  stored.close();
  for (const bad of ["", "opwscim_" + "x".repeat(43), "opwev_" + "x".repeat(43), owner.api.token!]) {
    const r = await identityProvider(bad).request("GET", "/scim/v2/Users");
    assert.equal(r.status, 401, bad.slice(0, 8));
    assert.deepEqual(r.body.schemas, ["urn:ietf:params:scim:api:messages:2.0:Error"]);
    const w = await identityProvider(bad).request("POST", "/scim/v2/Users", { userName: `x@${domain}` });
    assert.equal(w.status, 401);
  }
  for (const api of ["/api/sync", "/api/members", "/api/admin/members", "/api/admin/scim", "/api/scim/pending", "/api/events/auditevents"]) {
    assert.equal((await idp.request("GET", api)).status, 401, `${api} with a SCIM token`);
  }
});

await step("discovery and health", async () => {
  const cfg = await idp.request("GET", "/scim/v2/ServiceProviderConfig");
  assert.equal(cfg.status, 200);
  assert.match(cfg.headers.get("content-type")!, /application\/scim\+json/);
  assert.deepEqual([cfg.body.patch.supported, cfg.body.bulk.supported, cfg.body.sort.supported, cfg.body.etag.supported], [true, false, false, false]);
  assert.deepEqual((await idp.request("GET", "/scim/v2/ResourceTypes")).body.Resources.map((r: Scim) => r.id), ["User", "Group"]);
  assert.equal((await idp.request("GET", "/scim/v2/Schemas")).body.totalResults, 2);
  assert.equal((await idp.request("GET", "/scim/health")).status, 200);
  assert.equal((await idp.request("GET", "/scim/v2/Nope")).status, 404);
});

let ada: Scim;
let grace: Scim;
let eng: Scim;

await step("users: invitations by email, stable ids, uniqueness, filters and paging", async () => {
  assert.deepEqual(await idp.findBy("Users", "userName", `ada@${domain}`), []);
  const r = await idp.createUser(`Ada@${domain}`);
  assert.equal(r.status, 201);
  ada = r.body;
  assert.deepEqual([ada.userName, ada.active, ada.externalId], [`ada@${domain}`, true, `ext-Ada@${domain}`]);
  assert.match(mailsTo(`ada@${domain}`).at(-1)!, /invite=/);
  assert.equal((await idp.createUser(`ada@${domain}`)).status, 409);
  const taken = await idp.createUser(owner.email);
  assert.deepEqual([taken.status, taken.body.scimType], [409, "uniqueness"]);
  assert.equal((await idp.createUser("not-an-email")).status, 400);
  assert.equal((await idp.request("POST", "/scim/v2/Users", undefined, "{nope")).status, 400);
  assert.equal((await idp.request("GET", `/scim/v2/Users?filter=${encodeURIComponent('title co "x"')}`)).body.scimType, "invalidFilter");
  grace = (await idp.createUser(`grace@${domain}`)).body;
  assert.equal((await idp.findBy("Users", "externalId", `ext-grace@${domain}`))[0].id, grace.id);
  const page = (await idp.request("GET", "/scim/v2/Users?startIndex=2&count=1")).body;
  assert.deepEqual([page.totalResults, page.itemsPerPage, page.startIndex], [3, 1, 2]);
});

await step("groups: created without keys, members pending, names unique across all groups", async () => {
  const r = await idp.createGroup("IdP Engineering", [ada.id]);
  assert.equal(r.status, 201);
  eng = r.body;
  assert.deepEqual(await idp.memberIds(eng.id), [ada.id]);
  assert.equal((await idp.createGroup("idp engineering")).status, 409);
  assert.equal((await idp.createGroup("Administrators")).status, 409);
  assert.equal((await idp.createGroup("Team Members")).status, 409);
  const listed = (await idp.request("GET", "/scim/v2/Groups?excludedAttributes=members")).body;
  assert.deepEqual(listed.Resources.map((g: Scim) => [g.displayName, g.members]), [["IdP Engineering", undefined]], "only SCIM groups are visible");
  const g = (await owner.api.groups()).find((x) => x.id === eng.id)!;
  assert.deepEqual([g.publicKey, g.scimManaged, g.memberIds], [null, true, []]);
  const team = (await owner.api.groups()).find((x) => x.name === "Team Members")!;
  assert.equal((await idp.request("GET", `/scim/v2/Groups/${team.id}`)).status, 404);
  assert.equal((await idp.patch(`/scim/v2/Groups/${team.id}`, { op: "add", path: "members", value: [{ value: ada.id }] })).status, 404);
});

// ───────────────────────────── the bridge account ─────────────────────────────

const bridgeEmail = `svc-scim-bridge-${run}@service.openpassword.local`;
const bridgeSecretKey = generateSecretKey();
const bridgePassword = "bridge-" + newId() + newId();
const bridgeMaterial = await createAccountMaterial(bridgeEmail, bridgePassword, bridgeSecretKey);
const bridgeAccount = { name: "SCIM bridge", email: bridgeEmail, salt: bridgeMaterial.salt, iterations: bridgeMaterial.iterations, verifier: bridgeMaterial.verifier, keyset: bridgeMaterial.keyset, role: "provisioner" as const };
const bridgeId = (await owner.api.createServiceAccount(bridgeAccount)).id;
const serviceToken = "opw_sa_" + toB64Url(utf8(JSON.stringify({ v: 1, url: BASE, email: bridgeEmail, secretKey: bridgeSecretKey, password: bridgePassword })));
const asBridge = async () => {
  const api = client();
  const r = await login(api, { email: bridgeEmail, secretKey: bridgeSecretKey, password: bridgePassword }, "e2e-bridge");
  api.token = r.session.token;
  return api;
};

// an administrator, and someone invited by hand (not by the identity provider)
await owner.api.invite({ email: `admin@${domain}`, role: "admin" });
const admin = await signup(`admin@${domain}`, "correct horse battery staple", inviteTokenFor(`admin@${domain}`));
await owner.api.confirmMember(admin.id, []);
await owner.api.invite({ email: `manual@${domain}`, role: "member" });
const manual = await signup(`manual@${domain}`, "correct horse battery staple", inviteTokenFor(`manual@${domain}`));

await step("the bridge account is an owner's to create, and can do nothing else", async () => {
  await assert.rejects(admin.api.createServiceAccount({ ...bridgeAccount, email: `svc2-${run}@service.openpassword.local` }), status(403));
  assert.ok(!(await owner.api.serviceAccounts()).some((s) => s.id === bridgeId), "managed under SCIM, not Developer");
  assert.ok(!(await owner.api.members()).some((m) => m.id === bridgeId), "not offered for vault sharing");
  await assert.rejects(owner.api.grantVault(engVault.id, { userId: bridgeId, permission: "view", encVaultKey: "x" }), status(400));
  await assert.rejects(owner.api.updateMember(bridgeId, { role: "admin" }), status(409));

  const b = await asBridge();
  const builtin = (await owner.api.groups()).find((x) => x.name === "Team Members")!;
  const kp = await createSharedKeypair(groupAad(eng.id));
  const forbidden: [string, () => Promise<unknown>][] = [
    ["sync", () => b.sync()],
    ["me", () => b.me()],
    ["members", () => b.members()],
    ["admin members", () => b.adminMembers()],
    ["groups", () => b.groups()],
    ["invite", () => b.invite({ email: `evil@${domain}`, role: "admin" })],
    ["invitations", () => b.invitations()],
    ["create vault", async () => b.createVault((await newVaultRecord(PERSONAL, "shared", owner.keys.publicKey)).record)],
    ["share vault", () => b.grantVault(engVault.id, { userId: bridgeId, permission: "manage", encVaultKey: "x" })],
    ["suspend", () => b.updateMember(admin.id, { state: "suspended" })],
    ["role", () => b.updateMember(manual.id, { role: "admin" })],
    ["remove", () => b.removeMember(manual.id)],
    ["delete group", () => b.deleteGroup(eng.id)],
    ["rename group", () => b.updateGroup(eng.id, { name: "mine" })],
    ["set members", () => b.updateGroup(eng.id, { memberIds: [bridgeId] })],
    ["built-in group", () => b.updateGroup(builtin.id, { keys: [{ userId: bridgeId, encGroupKey: "x" }] })],
    ["confirm a hand invitation", () => b.confirmMember(manual.id, [])],
    ["SCIM token", () => b.createScimToken({ expiresInDays: null })],
    ["SCIM settings", () => b.saveScimSettings({ onDelete: "delete" })],
    ["service account", () => b.createServiceAccount({ ...bridgeAccount, email: `svc3-${run}@service.openpassword.local` })],
    ["events token", () => b.createEventToken({ name: "x", scopes: ["auditevents"], expiresInDays: null })],
    ["activity", () => b.activity()],
    [
      "give a new group's key to a member",
      () => b.initGroupKeys(eng.id, { publicKey: kp.publicKeyJwk, encPrivateKey: kp.encPrivateKey, keys: [{ userId: bridgeId, encGroupKey: "x" }, { userId: manual.id, encGroupKey: "x" }] }),
    ],
  ];
  for (const [what, call] of forbidden) await assert.rejects(call(), status(403), what);
  assert.equal((await owner.api.groups()).find((x) => x.id === eng.id)!.publicKey, null);
  await assert.rejects(owner.api.scimPending(), status(403), "the work list is the bridge's");
  await b.signout();
});

// ───────────────────────────── provisioning with a running bridge ─────────────────────────────

let adaPerson: Person;

await step("the bridge keys new groups; a provisioned person signs up, is confirmed, and decrypts the shared vault", async () => {
  await startBridge(serviceToken);
  const g = await until("group keys", async () => (await owner.api.groups()).find((x) => x.id === eng.id && x.publicKey && x.myEncGroupKey));
  assert.deepEqual([...g.keyHolderIds].sort(), [owner.id, admin.id, bridgeId].sort(), "the bridge, owners and administrators");
  await unwrapVaultKey(g.myEncGroupKey!, owner.keys.privateKey);
  await grantGroup(engVault, eng.id);

  adaPerson = await signup(`ada@${domain}`, "a long enough password", inviteTokenFor(`ada@${domain}`));
  assert.equal(adaPerson.id, ada.id, "the SCIM id survives sign-up");
  assert.equal(adaPerson.session.user.state, "invited");
  assert.ok(!(await titles(adaPerson)).includes("Deploy key"), "nothing shared before confirmation");
  await until("confirmation", async () => (await adaPerson.api.me()).user.state === "active");
  assert.ok((await titles(adaPerson)).includes("Deploy key"), "decrypts the group's vault");
  assert.ok(!(await titles(adaPerson)).includes("Router password"));
  const res = (await idp.request("GET", `/scim/v2/Users/${ada.id}`)).body;
  assert.deepEqual([res.active, res.groups.map((x: Scim) => x.value)], [true, [eng.id]]);
  assert.equal((await owner.api.adminMembers()).find((m) => m.id === manual.id)!.state, "invited", "hand invitations are left to administrators");
});

let ops: Scim;

await step("group membership follows the identity provider: added by the bridge, removed at once", async () => {
  ops = (await idp.createGroup("IdP Operations")).body;
  await until("keys for the second group", async () => (await owner.api.groups()).find((x) => x.id === ops.id && x.publicKey));
  await grantGroup(opsVault, ops.id);
  // Entra style: capitalised op
  assert.equal((await idp.patch(`/scim/v2/Groups/${ops.id}`, { op: "Add", path: "members", value: [{ value: ada.id }] })).status, 200);
  assert.deepEqual(await idp.memberIds(ops.id), [ada.id], "reported at once");
  await until("membership", async () => (await titles(adaPerson)).includes("Router password"));
  // Okta style: remove by filter
  await idp.patch(`/scim/v2/Groups/${ops.id}`, { op: "remove", path: `members[value eq "${ada.id}"]` });
  assert.ok(!(await titles(adaPerson)).includes("Router password"), "removal needs no bridge");
  assert.deepEqual(await idp.memberIds(ops.id), []);
  // replace (PUT), and rename
  const put = await idp.request("PUT", `/scim/v2/Groups/${ops.id}`, { displayName: "IdP Platform", members: [{ value: ada.id }] });
  assert.deepEqual([put.status, put.body.displayName, put.body.members.length], [200, "IdP Platform", 1]);
  await until("membership again", async () => (await titles(adaPerson)).includes("Router password"));
  await idp.patch(`/scim/v2/Groups/${ops.id}`, { op: "replace", value: { id: ops.id, displayName: "IdP Operations" } }, { op: "replace", path: "members", value: [] });
  assert.ok(!(await titles(adaPerson)).includes("Router password"));
});

await step("the bridge can't add people the identity provider didn't", async () => {
  const b = await asBridge();
  const g = await b.updateGroup(eng.id, { keys: [{ userId: manual.id, encGroupKey: "x" }] });
  assert.ok(!g.memberIds.includes(manual.id) && !g.keyHolderIds.includes(manual.id));
  await assert.rejects(b.confirmMember(ada.id, []), status(409));
  await b.signout();
});

await step("health and metrics of the bridge, and no secrets in its log", async () => {
  const h = await fetch(bridgeUrl + "/health");
  assert.equal(h.status, 200);
  assert.equal(((await h.json()) as { status: string }).status, "ok");
  const metrics = await (await fetch(bridgeUrl + "/metrics")).text();
  assert.match(metrics, /^opw_scim_bridge_confirmed_total 1$/m);
  assert.match(metrics, /^opw_scim_bridge_groups_keyed_total 2$/m);
  for (const line of bridgeLog.trim().split("\n")) JSON.parse(line);
  for (const secret of [serviceToken, bridgePassword, bridgeSecretKey, "@" + domain]) assert.ok(!bridgeLog.includes(secret), "log has no secrets or addresses");
});

await step("deprovisioning: active false suspends and ends sessions; reactivation restores access", async () => {
  // Okta style
  const r = await idp.patch(`/scim/v2/Users/${ada.id}`, { op: "replace", value: { active: false } });
  assert.deepEqual([r.status, r.body.active], [200, false]);
  await assert.rejects(adaPerson.api.sync(), status(401));
  await assert.rejects(login(client(), adaPerson, "e2e"), status(403));
  // Entra style: strings
  const back = await idp.patch(`/scim/v2/Users/${ada.id}`, { op: "Replace", path: "active", value: "True" }, { op: "Replace", path: "name.familyName", value: "Lovelace" });
  assert.deepEqual([back.body.active, back.body.displayName], [true, "ada Lovelace"]);
  adaPerson.api.token = (await login(client(), adaPerson, "e2e")).session.token;
  assert.ok((await titles(adaPerson)).includes("Deploy key"));
  const rename = await idp.patch(`/scim/v2/Users/${ada.id}`, { op: "replace", path: "userName", value: `other@${domain}` });
  assert.deepEqual([rename.status, rename.body.scimType], [400, "mutability"]);
});

await step("deactivated before sign-up or before confirmation", async () => {
  const hopper = (await idp.createUser(`hopper@${domain}`)).body;
  const first = inviteTokenFor(`hopper@${domain}`);
  await idp.patch(`/scim/v2/Users/${hopper.id}`, { op: "replace", value: { active: false } });
  await assert.rejects(client().invitation(first), status(404));
  await assert.rejects(signup(`hopper@${domain}`, "a long enough password", first), status(410));
  await idp.patch(`/scim/v2/Users/${hopper.id}`, { op: "replace", value: { active: true } });
  const second = inviteTokenFor(`hopper@${domain}`);
  assert.notEqual(second, first);
  await stopBridge();
  const p = await signup(`hopper@${domain}`, "a long enough password", second);
  await idp.patch(`/scim/v2/Users/${hopper.id}`, { op: "replace", value: { active: false } });
  await assert.rejects(p.api.sync(), status(401));
  await idp.patch(`/scim/v2/Users/${hopper.id}`, { op: "replace", value: { active: true } });
  const state = (await owner.api.adminMembers()).find((m) => m.id === hopper.id)!.state;
  assert.equal(state, "invited", "lifting the suspension doesn't skip confirmation");
  await startBridge(serviceToken);
  p.api.token = (await login(client(), p, "e2e")).session.token;
  await until("confirmation", async () => (await p.api.me()).user.state === "active");
});

await step("owners can't be suspended or deleted; administrators' invitations aren't exposed", async () => {
  const [o] = await idp.findBy("Users", "userName", owner.email);
  assert.equal(o.id, owner.id);
  for (const onDelete of ["suspend", "delete"] as const) {
    await owner.api.saveScimSettings({ onDelete });
    assert.equal((await idp.patch(`/scim/v2/Users/${o.id}`, { op: "replace", value: { active: false } })).status, 403);
    assert.equal((await idp.request("PUT", `/scim/v2/Users/${o.id}`, { userName: owner.email, active: false })).status, 403);
    assert.equal((await idp.request("DELETE", `/scim/v2/Users/${o.id}`)).status, 403);
  }
  await owner.api.saveScimSettings({ onDelete: "suspend" });
  assert.equal((await owner.api.me()).user.state, "active");
  await owner.api.invite({ email: `boss@${domain}`, role: "owner" });
  assert.deepEqual(await idp.findBy("Users", "userName", `boss@${domain}`), []);
  assert.equal((await idp.createUser(`boss@${domain}`)).status, 409);
  assert.equal((await idp.request("GET", `/scim/v2/Users/${bridgeId}`)).status, 404, "service accounts are invisible");
  assert.equal((await idp.request("DELETE", `/scim/v2/Users/${bridgeId}`)).status, 404);
});

await step("guests: invited by userType or group, never in groups, one vault", async () => {
  const g1 = (await idp.createUser(`guest1@${domain}`, { userType: "Guest" })).body;
  const refused = await idp.patch(`/scim/v2/Groups/${eng.id}`, { op: "add", path: "members", value: [{ value: g1.id }] });
  assert.deepEqual([refused.status, refused.body.scimType], [400, "invalidValue"]);

  await owner.api.saveScimSettings({ guestGroup: "Contractors" });
  const g2 = (await idp.createUser(`guest2@${domain}`)).body;
  await idp.patch(`/scim/v2/Groups/${eng.id}`, { op: "add", path: "members", value: [{ value: g2.id }] });
  const contractors = (await idp.createGroup("Contractors", [g2.id])).body;
  assert.equal((await idp.request("GET", `/scim/v2/Users/${g2.id}`)).body.userType, "Guest");
  assert.ok(!(await idp.memberIds(eng.id)).includes(g2.id), "becoming a guest leaves the other groups");
  const notGuest = await idp.patch(`/scim/v2/Groups/${contractors.id}`, { op: "add", path: "members", value: [{ value: ada.id }] });
  assert.equal(notGuest.status, 400);

  const guest = await signup(`guest2@${domain}`, "a long enough password", inviteTokenFor(`guest2@${domain}`));
  assert.equal(guest.session.user.role, "guest");
  await until("guest confirmation", async () => (await guest.api.me()).user.state === "active");
  assert.deepEqual(await titles(guest), []);
  await assert.rejects(owner.api.updateGroup(eng.id, { memberIds: [guest.id] }), status(400));
  const pub = await importPublicKey(guest.session.keyset.publicKey);
  await owner.api.grantVault(engVault.id, { userId: guest.id, permission: "view", encVaultKey: await wrapVaultKey(engVault.key, pub) });
  await assert.rejects(owner.api.grantVault(opsVault.id, { userId: guest.id, permission: "view", encVaultKey: await wrapVaultKey(opsVault.key, pub) }), status(409));
  assert.equal((await owner.api.groups()).find((x) => x.id === contractors.id)!.publicKey, null, "the guest group never gets keys");

  // the bridge can't give a guest group keys either, even calling the API itself
  await stopBridge();
  const g3 = (await idp.createUser(`guest3@${domain}`, { userType: "Guest" })).body;
  await signup(`guest3@${domain}`, "a long enough password", inviteTokenFor(`guest3@${domain}`));
  const b = await asBridge();
  await assert.rejects(b.confirmMember(g3.id, [], [{ groupId: eng.id, encGroupKey: "x" }]), status(400));
  await assert.rejects(b.confirmMember(g3.id, [{ vaultId: engVault.id, encVaultKey: "x", permission: "view" }]), status(403));
  await b.signout();
  await startBridge(serviceToken);
});

await step("DELETE suspends by default, or removes the person when configured; invitations are revoked", async () => {
  assert.equal((await idp.request("DELETE", `/scim/v2/Users/${ada.id}`)).status, 204);
  assert.equal((await idp.request("GET", `/scim/v2/Users/${ada.id}`)).body.active, false);
  await owner.api.saveScimSettings({ onDelete: "delete" });
  assert.equal((await idp.request("DELETE", `/scim/v2/Users/${ada.id}`)).status, 204);
  assert.equal((await idp.request("GET", `/scim/v2/Users/${ada.id}`)).status, 404);
  await assert.rejects(login(client(), adaPerson, "e2e"), status(401));
  const invite = inviteTokenFor(`grace@${domain}`);
  assert.equal((await idp.request("DELETE", `/scim/v2/Users/${grace.id}`)).status, 204);
  await assert.rejects(client().invitation(invite), status(404));
  assert.equal((await idp.createUser(`ada@${domain}`)).status, 201, "can be provisioned again");
  assert.equal((await idp.request("DELETE", `/scim/v2/Groups/${ops.id}`)).status, 204);
  assert.equal((await idp.request("GET", `/scim/v2/Groups/${ops.id}`)).status, 404);
});

await step("everything is in the activity log and the Events API", async () => {
  const log = await owner.api.activity({ action: "scim.", limit: 200 });
  const actions = new Set(log.map((e) => e.action));
  for (const a of ["scim.user.invite", "scim.user.suspend", "scim.user.reactivate", "scim.user.delete", "scim.group.create", "scim.group.update", "scim.group.delete", "scim.group.keys", "scim.member.confirm", "scim.member.group", "scim.token_create"]) {
    assert.ok(actions.has(a), a);
  }
  assert.ok(log.filter((e) => e.action === "scim.member.confirm").every((e) => e.userId === bridgeId));
  const { token } = await owner.api.createEventToken({ name: "siem", scopes: ["auditevents"], expiresInDays: 1 });
  const events = await (await fetch(`${BASE}/api/events/auditevents?limit=1000`, { headers: { authorization: `Bearer ${token}` } })).text();
  assert.match(events, /scim\.member\.confirm/);
});

await step("accounts are isolated", async () => {
  const other = await signup(`other-${run}@example.org`, "correct horse battery staple");
  const theirs = identityProvider((await other.api.createScimToken({ expiresInDays: null })).token);
  assert.equal((await theirs.request("GET", `/scim/v2/Users/${owner.id}`)).status, 404);
  assert.equal((await theirs.request("GET", `/scim/v2/Groups/${eng.id}`)).status, 404);
  assert.equal((await theirs.request("GET", "/scim/v2/Users")).body.totalResults, 1);
  await assert.rejects(other.api.revokeScimToken(scimTokenId), status(404));
});

await step("tokens: expiry, revocation and rate limit", async () => {
  const expired = await owner.api.createScimToken({ expiresInDays: 1 });
  dbRun("UPDATE scim_tokens SET expires_at = ? WHERE id = ?", Date.now() - 1000, expired.id);
  assert.equal((await identityProvider(expired.token).request("GET", "/scim/health")).status, 401);

  await owner.api.revokeScimToken(scimTokenId);
  assert.equal((await idp.request("GET", "/scim/health")).status, 401, "revoking is immediate");
  assert.equal((await idp.createUser(`late@${domain}`)).status, 401);

  const busy = identityProvider((await owner.api.createScimToken({ expiresInDays: 1 })).token);
  let limited: Awaited<ReturnType<typeof busy.request>> | null = null;
  for (let i = 0; i < 700 && !limited; i += 20) {
    const batch = await Promise.all(Array.from({ length: 20 }, () => busy.request("GET", "/scim/health")));
    limited = batch.find((r) => r.status === 429) ?? null;
  }
  assert.ok(limited, "429 after 600 requests a minute");
  assert.ok(Number(limited.headers.get("retry-after")) > 0);
  assert.equal(limited.body.status, "429");

  let guesses = 0;
  while ((await identityProvider("opwscim_" + "y".repeat(43)).request("GET", "/scim/health")).status === 401 && guesses < 100) guesses++;
  assert.ok(guesses <= 30, "guessing is rate limited per address");
});

await step("deleting the bridge account ends it", async () => {
  await owner.api.deleteServiceAccount(bridgeId);
  await until("the bridge to notice", async () => (await fetch(bridgeUrl + "/metrics").then((r) => r.text())).match(/^opw_scim_bridge_errors_total [1-9]/m), 30_000);
  await stopBridge();
});

console.log(`\n${passed} steps passed`);
process.exit(0);
