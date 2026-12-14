/**
 * Users API end to end (docs/users-api.md): tokens and scopes, listing, suspending and reactivating, owners and the
 * token's creator protected, the audit log, and SCIM-managed people.
 *
 *   node --experimental-strip-types --no-warnings tests/users-api.e2e.ts http://localhost:3000 path/to/.data
 *
 * The server needs no SMTP_URL (emails are read from the data directory's outbox).
 */
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import {
  ApiClient,
  ApiError,
  createAccountMaterial,
  generateSecretKey,
  login,
  newVaultRecord,
  type ApiTokenScope,
  type AuditEvent,
} from "../../../packages/core/src/index.ts";

const BASE = (process.argv[2] ?? "http://localhost:3000").replace(/\/$/, "");
const DATA = process.argv[3] ?? path.join(process.cwd(), ".data");
const run = Date.now().toString(36);
let passed = 0;
const step = async (name: string, fn: () => Promise<void>) => {
  await fn();
  passed++;
  console.log(`  ✓ ${name}`);
};

let nextIp = 1;
/** An API client with its own address, so the run doesn't trip per-IP sign-up limits. */
function client() {
  const ip = `10.88.${Math.floor(Math.random() * 250)}.${nextIp++ % 250}`;
  return new ApiClient({
    baseUrl: BASE,
    fetch: (input, init = {}) => {
      const h = new Headers(init.headers);
      h.set("x-forwarded-for", ip);
      return fetch(input, { ...init, headers: h });
    },
  });
}

function lastMail(to: string): string {
  const dir = path.join(DATA, "outbox");
  const f = fs.readdirSync(dir).filter((n) => n.includes(to.replace(/[^a-z0-9@.]/gi, "_"))).sort().at(-1)!;
  return fs.readFileSync(path.join(dir, f), "utf8");
}

async function signup(name: string, inviteToken?: string) {
  const api = client();
  const email = `${name}-${run}@example.com`;
  const password = "a long enough passphrase 42";
  let emailToken: string | undefined;
  if (!inviteToken && (await api.signupConfig()).emailVerification) {
    const { verificationId } = await api.signupEmail(email);
    emailToken = (await api.signupEmailVerify(verificationId, lastMail(email).match(/^\d{6}$/m)![0])).emailToken;
  }
  const secretKey = generateSecretKey();
  const m = await createAccountMaterial(email, password, secretKey);
  const personal = await newVaultRecord({ name: "Personal", description: "", icon: "personal", color: "#4f7cff" }, "personal", m.keys.publicKey);
  const s = await api.signup({
    account: inviteToken ? undefined : { name: `Users ${run}`, type: "business" },
    inviteToken,
    user: { name, email },
    salt: m.salt,
    iterations: m.iterations,
    verifier: m.verifier,
    keyset: m.keyset,
    vault: { id: personal.record.id, encAttrs: personal.record.encAttrs, encVaultKey: personal.record.encVaultKey },
    deviceName: "users-api e2e",
    emailToken,
  });
  api.token = s.token;
  return { api, email, id: s.user.id, creds: { email, secretKey, password } };
}
type Person = Awaited<ReturnType<typeof signup>>;

async function join(owner: Person, name: string, role: "member" | "admin", confirm = true) {
  const inv = await owner.api.invite({ email: `${name}-${run}@example.com`, role });
  const p = await signup(name, inv.token);
  if (confirm) await owner.api.confirmMember(p.id, []);
  return p;
}

interface ApiUser {
  uuid: string;
  email: string;
  name: string;
  role: string;
  state: string;
  managedBy: "scim" | null;
}
async function api<T = ApiUser & { code?: string; error?: string }>(token: string | null, method: string, p: string): Promise<{ status: number; body: T }> {
  const r = await fetch(BASE + p, { method, headers: token ? { authorization: `Bearer ${token}` } : {} });
  return { status: r.status, body: (await r.json()) as T };
}
const answers = async (token: string | null, method: string, p: string, status: number, code?: string) => {
  const r = await api(token, method, p);
  assert.equal(r.status, status, `${method} ${p}: ${JSON.stringify(r.body)}`);
  if (code) assert.equal(r.body.code, code);
  return r.body;
};
const act = (token: string, id: string, what: "suspend" | "reactivate") => answers(token, "POST", `/api/users/${id}/${what}`, 200);

console.log(`Users API e2e against ${BASE}`);
const owner = await signup("u-owner");
const admin = await join(owner, "u-admin", "admin");
const member = await join(owner, "u-member", "member");
const pending = await join(owner, "u-pending", "member", false);
const outsider = await signup("u-outsider"); // another account

const token = async (by: Person, scopes: ApiTokenScope[]) => (await by.api.createEventToken({ name: scopes.join("+"), scopes, expiresInDays: 1 })).token;
const rw = await token(owner, ["users:read", "users:write"]);
const ro = await token(owner, ["users:read"]);
const eventsOnly = await token(owner, ["auditevents"]);

await step("tokens need the scope; only administrators create them", async () => {
  await assert.rejects(member.api.createEventToken({ name: "x", scopes: ["users:read"], expiresInDays: 1 }), (e) => e instanceof ApiError && e.status === 403);
  await assert.rejects(owner.api.createEventToken({ name: "x", scopes: ["users:delete" as ApiTokenScope], expiresInDays: 1 }), (e) => e instanceof ApiError && e.status === 400);
  await answers(null, "GET", "/api/users", 401);
  await answers("opwev_" + "x".repeat(43), "GET", "/api/users", 401);
  await answers(owner.api.token, "GET", "/api/users", 401); // a session isn't a token
  await answers(eventsOnly, "GET", "/api/users", 403, "scope");
  await answers(ro, "POST", `/api/users/${member.id}/suspend`, 403, "scope");
  await answers(rw, "GET", "/api/events/auditevents", 403, "scope");
});

await step("list and get: this account's people only, with filters and cursors", async () => {
  await owner.api.createServiceAccount({ name: "Robot", email: `svc-${run}@service.openpassword.local`, ...(await serviceMaterial()) });
  const all = (await api<{ items: ApiUser[]; has_more: boolean; cursor: string }>(ro, "GET", "/api/users")).body;
  assert.deepEqual(all.items.map((u) => u.name), ["u-owner", "u-admin", "u-member", "u-pending"]);
  assert.equal(all.has_more, false);
  assert.deepEqual(Object.keys(all.items[0]).sort(), ["authMethod", "createdAt", "email", "externalId", "lastAuthAt", "managedBy", "mfaEnabled", "name", "role", "state", "uuid"]);
  const first = (await api<{ items: ApiUser[]; has_more: boolean; cursor: string }>(ro, "GET", "/api/users?limit=3")).body;
  assert.deepEqual([first.items.length, first.has_more], [3, true]);
  const rest = (await api<{ items: ApiUser[]; has_more: boolean }>(ro, "GET", `/api/users?limit=3&cursor=${first.cursor}`)).body;
  assert.deepEqual(rest.items.map((u) => u.name), ["u-pending"]);
  const found = (await api<{ items: ApiUser[] }>(ro, "GET", `/api/users?email=${encodeURIComponent(member.email.toUpperCase())}`)).body;
  assert.deepEqual(found.items.map((u) => u.uuid), [member.id]);
  assert.equal((await answers(ro, "GET", `/api/users/${pending.id}`, 200)).state, "invited");
  await answers(ro, "GET", `/api/users/${outsider.id}`, 404);
  await answers(rw, "POST", `/api/users/${outsider.id}/suspend`, 404);
});

async function serviceMaterial() {
  const m = await createAccountMaterial(`svc-${run}@service.openpassword.local`, "service password long enough 42", generateSecretKey());
  return { salt: m.salt, iterations: m.iterations, verifier: m.verifier, keyset: m.keyset };
}

const audit = async () => (await api<{ items: AuditEvent[] }>(eventsOnly, "GET", "/api/events/auditevents?limit=1000")).body.items;

await step("suspend ends sessions and blocks sign-in; reactivate undoes it; every change is logged once", async () => {
  await member.api.sync();
  assert.equal((await act(rw, member.id, "suspend")).state, "suspended");
  await assert.rejects(member.api.sync(), (e) => e instanceof ApiError && e.status === 401);
  await assert.rejects(login(client(), member.creds, "again"));
  assert.equal((await act(rw, member.id, "suspend")).state, "suspended"); // idempotent
  assert.equal((await act(rw, member.id, "reactivate")).state, "active");
  assert.equal((await act(rw, member.id, "reactivate")).state, "active");
  await login(client(), member.creds, "back");
  const log = (await audit()).filter((e) => e.object_uuid === member.id && /suspend|reactivate/.test(e.action));
  assert.deepEqual(log.map((e) => e.action), ["member.suspend", "member.reactivate"]);
  assert.equal(log[0].aux_info.via, "users_api");
  assert.equal(log[0].aux_info.name, "users:read+users:write");
  assert.equal(log[0].actor.uuid, null);
});

await step("someone waiting for confirmation goes back to waiting", async () => {
  assert.equal((await act(rw, pending.id, "suspend")).state, "suspended");
  assert.equal((await act(rw, pending.id, "reactivate")).state, "invited");
});

await step("owners are never touched, and a token can't suspend its creator", async () => {
  await answers(rw, "POST", `/api/users/${owner.id}/suspend`, 403, "owner_protected");
  await answers(rw, "POST", `/api/users/${owner.id}/reactivate`, 403, "owner_protected");
  const byAdmin = await token(admin, ["users:read", "users:write"]);
  await answers(byAdmin, "POST", `/api/users/${owner.id}/suspend`, 403, "owner_protected");
  await answers(byAdmin, "POST", `/api/users/${admin.id}/suspend`, 409, "self");
});

await step("an administrator can be suspended (an owner remains); their tokens stop working with their role", async () => {
  const byAdmin = await token(admin, ["users:read", "users:write"]);
  assert.equal((await act(rw, admin.id, "suspend")).state, "suspended");
  await answers(byAdmin, "GET", "/api/users", 403, "creator_not_admin");
  await act(rw, admin.id, "reactivate");
  await answers(byAdmin, "GET", "/api/users", 200);
  await owner.api.updateMember(admin.id, { role: "member" });
  await answers(byAdmin, "POST", `/api/users/${member.id}/suspend`, 403, "creator_not_admin");
  await owner.api.updateMember(admin.id, { role: "admin" });
});

await step("SCIM: a deactivation by the identity provider is only lifted there", async () => {
  await owner.api.scimInfo();
  const scim = await (await fetch(`${BASE}/api/admin/scim/tokens`, { method: "POST", headers: { authorization: `Bearer ${owner.api.token}`, "content-type": "application/json" }, body: JSON.stringify({ expiresInDays: 1 }) })).json() as { token: string };
  assert.ok(scim.token, JSON.stringify(scim));
  const patch = async (active: boolean) => {
    const r = await fetch(`${BASE}/scim/v2/Users/${member.id}`, {
      method: "PATCH",
      headers: { authorization: `Bearer ${scim.token}`, "content-type": "application/scim+json" },
      body: JSON.stringify({ schemas: ["urn:ietf:params:scim:api:messages:2.0:PatchOp"], Operations: [{ op: "replace", value: { externalId: `idp-${run}`, active } }] }),
    });
    assert.equal(r.status, 200, await r.text());
  };
  await patch(false);
  const u = await answers(ro, "GET", `/api/users/${member.id}`, 200);
  assert.deepEqual([u.state, u.managedBy], ["suspended", "scim"]);
  await answers(rw, "POST", `/api/users/${member.id}/reactivate`, 409, "scim_deactivated");
  await patch(true);
  // a suspension made through the API can be lifted through it, also for people the identity provider manages
  await act(rw, member.id, "suspend");
  assert.equal((await act(rw, member.id, "reactivate")).state, "active");
});

await step("changes are rate limited per token, and revoking a token stops it", async () => {
  const t = await owner.api.createEventToken({ name: "burst", scopes: ["users:write"], expiresInDays: 1 });
  let limited = 0;
  for (let i = 0; i < 62; i++) if ((await api(t.token, "POST", `/api/users/${member.id}/reactivate`)).status === 429) limited++;
  assert.ok(limited >= 2, `expected 429s, got ${limited}`);
  const list = await owner.api.eventTokens();
  await owner.api.revokeEventToken(list.find((x) => x.name === "users:read")!.id);
  await answers(ro, "GET", "/api/users", 401, "token_revoked");
});

console.log(`\n${passed} steps passed`);
