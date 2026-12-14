/**
 * End-to-end test of service account tokens against a running server (docs/service-accounts.md): rotation from the
 * admin console (new keys, every vault and group key re-wrapped), the token holder's own rotation with
 * `opw service-account rotate`, expiry dates, the usage view, and what each of them shuts off.
 *
 *   node --experimental-strip-types --no-warnings tests/service-accounts.e2e.ts http://localhost:3000 path/to/.data
 */
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import {
  ApiClient,
  ApiError,
  DEFAULT_GENERATOR,
  KeyRing,
  applySync,
  createAccountMaterial,
  createSharedKeypair,
  encryptItem,
  generatePassword,
  generateSecretKey,
  groupAad,
  importPublicKey,
  login,
  newId,
  newItem,
  newVaultRecord,
  passwordMaterial,
  presetMask,
  setEnvironmentVariables,
  srpAuthenticate,
  toB64Url,
  utf8,
  wrapVaultKey,
  type Credentials,
  type Keyset,
} from "../../../packages/core/src/index.ts";
import type { ServiceAccount, ServiceAccountDetail } from "../src/lib/service-account-types.ts";

const BASE = process.argv[2] ?? "http://localhost:3000";
const DATA = process.argv[3] ?? path.join(process.cwd(), ".data");
const CLI = path.resolve(path.dirname(new URL(import.meta.url).pathname), "../../cli/src/main.ts");
const run = Date.now().toString(36);
const work = fs.mkdtempSync(path.join(os.tmpdir(), "opw-sa-e2e-"));
let passed = 0;
const step = async (name: string, fn: () => Promise<void>) => {
  await fn();
  passed++;
  console.log(`  ✓ ${name}`);
};
const status = (n: number, code?: string) => (e: unknown) => e instanceof ApiError && e.status === n && (!code || e.code === code);

/** A raw request, for the routes only the web app and the CLI command call. */
async function call<T>(api: ApiClient, method: string, p: string, body?: unknown): Promise<T> {
  const res = await fetch(BASE + p, {
    method,
    headers: { "x-opw-client": "1", "content-type": "application/json", ...(api.token ? { authorization: `Bearer ${api.token}` } : {}) },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  const data = (res.status === 204 ? undefined : await res.json()) as T & { error?: string; code?: string };
  if (!res.ok) throw new ApiError(res.status, data!.code ?? "error", data!.error ?? res.statusText, data as Record<string, unknown>);
  return data;
}

function lastMail(to: string): string {
  const dir = path.join(DATA, "outbox");
  const files = fs.readdirSync(dir).filter((f) => f.includes(to.replace(/[^a-z0-9@.]/gi, "_"))).sort();
  return fs.readFileSync(path.join(dir, files[files.length - 1]), "utf8");
}

async function signup(email: string, inviteToken?: string) {
  const api = new ApiClient({ baseUrl: BASE });
  let emailToken: string | undefined;
  if (!inviteToken && (await api.signupConfig()).emailVerification) {
    const { verificationId } = await api.signupEmail(email);
    emailToken = (await api.signupEmailVerify(verificationId, lastMail(email).match(/^\d{6}$/m)![0])).emailToken;
  }
  const secretKey = generateSecretKey();
  const password = "a long enough passphrase 42";
  const m = await createAccountMaterial(email, password, secretKey);
  const personal = await newVaultRecord({ name: "Personal", description: "", icon: "personal", color: "#4f7cff" }, "personal", m.keys.publicKey);
  const s = await api.signup({
    account: inviteToken ? undefined : { name: `SA ${run}`, type: "business" },
    inviteToken,
    user: { name: email.split("@")[0], email },
    salt: m.salt,
    iterations: m.iterations,
    verifier: m.verifier,
    keyset: m.keyset,
    vault: { id: personal.record.id, encAttrs: personal.record.encAttrs, encVaultKey: personal.record.encVaultKey },
    deviceName: "service-accounts e2e",
    emailToken,
  });
  api.token = s.token;
  return { api, email, keys: m.keys, id: s.user.id, creds: { email, secretKey, password } };
}
type Person = Awaited<ReturnType<typeof signup>>;

const secrets = () => ({ secretKey: generateSecretKey(), password: generatePassword({ ...DEFAULT_GENERATOR, mode: "random", length: 40, digits: true, symbols: true }) });
const tokenOf = (c: Credentials) => "opw_sa_" + toB64Url(utf8(JSON.stringify({ v: 1, url: BASE, ...c })));
const parseToken = (t: string): Credentials => JSON.parse(Buffer.from(t.slice("opw_sa_".length), "base64url").toString("utf8"));

async function createSa(admin: Person, name: string, extra: Record<string, unknown> = {}) {
  const email = `svc-${name}-${run}@service.openpassword.local`;
  const s = secrets();
  const m = await createAccountMaterial(email, s.password, s.secretKey);
  const created = await call<ServiceAccount>(admin.api, "POST", "/api/admin/service-accounts", { name, email, salt: m.salt, iterations: m.iterations, verifier: m.verifier, keyset: m.keyset, ...extra });
  return { id: created.id, email, creds: { email, ...s }, keyset: m.keyset, publicKey: await importPublicKey(m.keyset.publicKey), created };
}

/** Signs in with a token's credentials and opens what it can see. */
async function signIn(creds: Credentials) {
  const api = new ApiClient({ baseUrl: BASE });
  const r = await login(api, creds, "service e2e");
  const open = async () => {
    const ring = new KeyRing(r.keys);
    return { ring, ...(await applySync(ring, await api.sync(), {}, true)) };
  };
  return { api, keys: r.keys, keyset: r.session.keyset, user: r.session.user, open };
}
const titles = async (s: Awaited<ReturnType<typeof signIn>>) => Object.values((await s.open()).items).map((i) => i.title).sort();

const opw = (token: string, args: string[]) =>
  spawnSync(process.execPath, ["--experimental-strip-types", "--no-warnings", CLI, ...args], {
    encoding: "utf8",
    env: { ...process.env, OPENPASSWORD_SERVICE_ACCOUNT_TOKEN: token, OPENPASSWORD_CONFIG_DIR: path.join(work, "cli"), NO_COLOR: "1" },
  });

// ───────────────────────────── setup ─────────────────────────────

console.log(`OpenPassword service account e2e against ${BASE}`);
const owner = await signup(`sa-owner-${run}@example.com`);
const join = async (who: string, role: "member" | "admin") => {
  const inv = await owner.api.invite({ email: `${who}-${run}@example.com`, role });
  const p = await signup(`${who}-${run}@example.com`, inv.token);
  await owner.api.confirmMember(p.id, []);
  return p;
};
const admin = await join("sa-admin", "admin");
const member = await join("sa-member", "member");

const vault = await newVaultRecord({ name: "Deploy", description: "", icon: "code", color: "#8e4ec6" }, "shared", owner.keys.publicKey);
await owner.api.createVault(vault.record);
const env = newItem("ENVIRONMENT", vault.record.id);
env.title = "Production";
const item = setEnvironmentVariables(env, [{ name: "API_KEY", value: "s3cret-value" }]);
await owner.api.putItem(item.id, { vaultId: vault.record.id, ...(await encryptItem(vault.key, item)), baseVersion: 0 });

const ci = await createSa(owner, "ci");
const grant = async (by: Person, v: typeof vault, sa: { id: string; publicKey: CryptoKey }, level: "view" | "edit" = "view") =>
  by.api.grantVault(v.record.id, { userId: sa.id, permission: level, permissions: presetMask(level), encVaultKey: await wrapVaultKey(v.key, sa.publicKey) });
await grant(owner, vault, ci);
let creds: Credentials = ci.creds;

// ───────────────────────────── the token holder ─────────────────────────────

await step("a new service account signs in, has no expiry date and reads its vault", async () => {
  assert.equal(ci.created.expiresAt, null);
  const s = await signIn(creds);
  assert.deepEqual(await titles(s), ["Production"]);
});

await step("opw service-account rotate: new token once, same keys, old token and sessions dead at once", async () => {
  const before = await signIn(creds);
  const old = tokenOf(creds);
  assert.equal(opw(old, ["service-account", "rotate"]).status, 2, "asks for --yes when it can't ask");
  const r = opw(old, ["service-account", "rotate", "--yes"]);
  assert.equal(r.status, 0, r.stderr);
  const lines = r.stdout.trim().split("\n");
  assert.equal(lines.length, 1, "only the token on stdout");
  const next = parseToken(lines[0]);
  assert.equal(next.email, ci.email);
  assert.notEqual(next.secretKey, creds.secretKey);
  assert.notEqual(next.password, creds.password);

  await assert.rejects(before.api.sync(), status(401), "the old session is gone");
  await assert.rejects(signIn(creds), status(401), "the old token is refused");
  creds = next;
  const s = await signIn(creds);
  assert.deepEqual(s.keyset.publicKey, ci.keyset.publicKey, "same key pair");
  assert.deepEqual(await titles(s), ["Production"]);
  assert.notEqual(opw(old, ["service-account", "rotate", "--yes"]).status, 0, "the old token can't rotate again");
});

await step("--out-file writes the new token (0600) and keeps an existing file unless --force", async () => {
  const file = path.join(work, "token");
  fs.writeFileSync(file, "keep me");
  const refused = opw(tokenOf(creds), ["service-account", "rotate", "--yes", "--out-file", file]);
  assert.equal(refused.status, 2, refused.stderr);
  assert.equal(fs.readFileSync(file, "utf8"), "keep me");
  await signIn(creds); // nothing changed
  const r = opw(tokenOf(creds), ["service-account", "rotate", "--yes", "--force", "--out-file", file]);
  assert.equal(r.status, 0, r.stderr);
  assert.equal(r.stdout, "");
  assert.equal((fs.statSync(file).mode & 0o777).toString(8), "600");
  assert.ok(!fs.existsSync(`${file}.opw-new`));
  creds = parseToken(fs.readFileSync(file, "utf8").trim());
  await signIn(creds);
});

await step("self-rotation needs a service account and a fresh proof of its current token", async () => {
  const fresh = await passwordMaterial(ci.email, creds.password, creds.secretKey);
  const body = { salt: fresh.salt, iterations: fresh.iterations, verifier: fresh.verifier, encSymKey: ci.keyset.encSymKey };
  const s = await signIn(creds);
  await assert.rejects(call(s.api, "POST", "/api/me/service-account/rotate", body), status(400, "proof_required"));
  const wrong = await srpAuthenticate(s.api, { ...creds, password: "not the password" });
  await assert.rejects(call(s.api, "POST", "/api/me/service-account/rotate", { ...body, proof: wrong.proof }), status(401));
  const mine = await srpAuthenticate(owner.api, owner.creds);
  await assert.rejects(call(owner.api, "POST", "/api/me/service-account/rotate", { ...body, proof: mine.proof }), status(403, "not_service"));
});

await step("a sign-in started before a rotation can't be finished with the old token", async () => {
  const api = new ApiClient({ baseUrl: BASE });
  const pending = await srpAuthenticate(api, creds);
  const r = opw(tokenOf(creds), ["service-account", "rotate", "--yes"]);
  assert.equal(r.status, 0, r.stderr);
  await assert.rejects(api.srpVerify({ ...pending.proof, deviceName: "late" }), status(401));
  creds = parseToken(r.stdout.trim());
});

await step("service accounts can't add ways in that would outlive a rotation, or be given a role", async () => {
  const s = await signIn(creds);
  await assert.rejects(s.api.mfaSetup(), status(403, "service_account"));
  await assert.rejects(call(s.api, "PUT", "/api/me/recovery-code", {}), status(403, "service_account"));
  await assert.rejects(owner.api.updateMember(ci.id, { role: "admin" }), status(409, "service_account"));
});

// ───────────────────────────── rotation from the admin console ─────────────────────────────

/** What the admin console does: new keys, every held vault key and group key wrapped to them. */
async function rotationFor(by: Person, saId: string, email: string, keysFor: { vaults: (typeof vault)[]; groups?: { id: string; key: CryptoKey }[] }, extra: Record<string, unknown> = {}) {
  const s = secrets();
  const m = await createAccountMaterial(email, s.password, s.secretKey);
  return {
    creds: { email, ...s } as Credentials,
    keyset: m.keyset as Keyset,
    send: async () =>
      call<ServiceAccount>(by.api, "POST", `/api/admin/service-accounts/${saId}/rotate`, {
        salt: m.salt,
        iterations: m.iterations,
        verifier: m.verifier,
        keyset: m.keyset,
        vaultKeys: await Promise.all(keysFor.vaults.map(async (v) => ({ vaultId: v.record.id, encVaultKey: await wrapVaultKey(v.key, m.keys.publicKey) }))),
        groupKeys: await Promise.all((keysFor.groups ?? []).map(async (g) => ({ groupId: g.id, encGroupKey: await wrapVaultKey(g.key, m.keys.publicKey) }))),
        ...extra,
      }),
  };
}

await step("an administrator who can't open one of its vaults can't rotate it, and nothing changes", async () => {
  const detail = await call<ServiceAccountDetail>(admin.api, "GET", `/api/admin/service-accounts/${ci.id}`);
  assert.deepEqual(detail.vaults.map((v) => [v.vaultId, v.rotatable]), [[vault.record.id, false]]);
  const attempt = await rotationFor(admin, ci.id, ci.email, { vaults: [vault] });
  await assert.rejects(attempt.send(), (e: ApiError) => e.status === 403 && e.code === "cant_rewrap" && (e.data as { vaults: string[] }).vaults[0] === vault.record.id);
  await signIn(creds);
});

await step("less access than the service account isn't enough (no new powers through a token)", async () => {
  await grant(owner, vault, ci, "edit");
  await owner.api.grantVault(vault.record.id, { userId: admin.id, permission: "view", permissions: presetMask("view"), encVaultKey: await wrapVaultKey(vault.key, await importPublicKey((await owner.api.adminMembers()).find((m) => m.id === admin.id)!.publicKey!)) });
  const attempt = await rotationFor(admin, ci.id, ci.email, { vaults: [vault] });
  await assert.rejects(attempt.send(), status(403, "cant_rewrap"));
});

await step("members can't rotate, and every held key has to be included", async () => {
  await assert.rejects((await rotationFor(member, ci.id, ci.email, { vaults: [vault] })).send(), status(403));
  await assert.rejects((await rotationFor(owner, ci.id, ci.email, { vaults: [] })).send(), status(409, "access_changed"));
  const extra = await newVaultRecord({ name: "Extra", description: "", icon: "home", color: "#30a46c" }, "shared", owner.keys.publicKey);
  await owner.api.createVault(extra.record);
  await assert.rejects((await rotationFor(owner, ci.id, ci.email, { vaults: [vault, extra] })).send(), status(409, "access_changed"));
});

// a group the service account belongs to: it holds that group's key, which has to move to the new keys too
const teamId = newId();
const team = await createSharedKeypair(groupAad(teamId));
const teamVault = await newVaultRecord({ name: "Team secrets", description: "", icon: "code", color: "#0091ff" }, "shared", owner.keys.publicKey);
await owner.api.createVault(teamVault.record);
await owner.api.createGroup({ id: teamId, name: "Robots", description: "", publicKey: team.publicKeyJwk, encPrivateKey: team.encPrivateKey, keys: [{ userId: owner.id, encGroupKey: await wrapVaultKey(team.holderKey, owner.keys.publicKey) }] });
await owner.api.updateGroup(teamId, { memberIds: [ci.id], keys: [{ userId: ci.id, encGroupKey: await wrapVaultKey(team.holderKey, ci.publicKey) }] });
await owner.api.grantVaultGroup(teamVault.record.id, { groupId: teamId, permission: "view", permissions: presetMask("view"), encVaultKey: await wrapVaultKey(teamVault.key, await importPublicKey(team.publicKeyJwk)) });
const teamItem = newItem("SECURE_NOTE", teamVault.record.id);
teamItem.title = "Through the group";
await owner.api.putItem(teamItem.id, { vaultId: teamVault.record.id, ...(await encryptItem(teamVault.key, teamItem)), baseVersion: 0 });

await step("rotation with new keys: old token and sessions dead, new one opens direct and group vaults", async () => {
  const before = await signIn(creds);
  assert.deepEqual(await titles(before), ["Production", "Through the group"]);
  await assert.rejects((await rotationFor(owner, ci.id, ci.email, { vaults: [vault] })).send(), status(409, "access_changed"), "group key left out");
  const next = await rotationFor(owner, ci.id, ci.email, { vaults: [vault], groups: [{ id: teamId, key: team.holderKey }] });
  const info = await next.send();
  assert.ok(info.rotatedAt);
  await assert.rejects(before.api.sync(), status(401));
  await assert.rejects(signIn(creds), status(401));
  creds = next.creds;
  const s = await signIn(creds);
  assert.notDeepEqual(s.keyset.publicKey, ci.keyset.publicKey, "new key pair");
  assert.deepEqual(await titles(s), ["Production", "Through the group"]);
});

// ───────────────────────────── expiry ─────────────────────────────

await step("expiry dates must be in the future", async () => {
  await assert.rejects(createSa(owner, "past", { expiresAt: Date.now() - 1000 }), status(400, "invalid_expiry"));
  await assert.rejects(call(owner.api, "PATCH", `/api/admin/service-accounts/${ci.id}`, { expiresAt: 5 }), status(400, "invalid_expiry"));
});

await step("an expired token: sessions stop, sign-in says why, rotating needs a new date", async () => {
  const s = await signIn(creds);
  const at = Date.now() + 1500;
  const info = await call<ServiceAccount>(owner.api, "PATCH", `/api/admin/service-accounts/${ci.id}`, { expiresAt: at });
  assert.equal(info.expiresAt, at);
  await s.api.sync();
  await new Promise((r) => setTimeout(r, 1700));
  await assert.rejects(s.api.sync(), status(401));
  await assert.rejects(signIn(creds), status(403, "token_expired"));
  const r = opw(tokenOf(creds), ["vault", "list"]);
  assert.notEqual(r.status, 0);
  assert.match(r.stderr, /expired/i);
  await assert.rejects((await rotationFor(owner, ci.id, ci.email, { vaults: [vault], groups: [{ id: teamId, key: team.holderKey }] })).send(), status(400, "invalid_expiry"));
  await call(owner.api, "PATCH", `/api/admin/service-accounts/${ci.id}`, { expiresAt: null });
  await signIn(creds);
});

await step("self-rotation keeps the expiry date", async () => {
  const at = Date.now() + 30 * 864e5;
  await call(owner.api, "PATCH", `/api/admin/service-accounts/${ci.id}`, { expiresAt: at });
  const r = opw(tokenOf(creds), ["service-account", "rotate", "--yes", "--json"]);
  assert.equal(r.status, 0, r.stderr);
  const out = JSON.parse(r.stdout) as { token: string; expiresAt: number };
  assert.equal(out.expiresAt, at);
  creds = parseToken(out.token);
  await signIn(creds);
});

// ───────────────────────────── the SCIM bridge ─────────────────────────────

await step("only an owner rotates or changes the SCIM bridge account", async () => {
  const bridge = await createSa(owner, "bridge", { role: "provisioner" });
  await assert.rejects((await rotationFor(admin, bridge.id, bridge.email, { vaults: [] })).send(), status(403));
  await assert.rejects(call(admin.api, "PATCH", `/api/admin/service-accounts/${bridge.id}`, { expiresAt: null }), status(403));
  const next = await rotationFor(owner, bridge.id, bridge.email, { vaults: [] });
  await next.send();
  await signIn(next.creds);
  await assert.rejects(signIn(bridge.creds), status(401));
});

// ───────────────────────────── usage ─────────────────────────────

await step("the usage view shows sign-ins, sessions, activity and reported item use", async () => {
  const s = await signIn(creds);
  await s.api.reportItemUsage([{ itemId: item.id, vaultId: vault.record.id, action: "reveal", field: "other", at: Date.now() }]);
  const d = await call<ServiceAccountDetail>(owner.api, "GET", `/api/admin/service-accounts/${ci.id}`);
  assert.ok(d.account.lastAuthAt && d.account.lastUsedAt);
  assert.ok(d.sessions.length >= 1);
  assert.ok(d.activity.some((a) => a.action === "signin"));
  assert.ok(d.activity.some((a) => a.action === "service_account.rotate_self"));
  assert.ok(d.activity.some((a) => a.action === "signin.failed" && a.details.reason === "expired"));
  assert.deepEqual(d.usage.map((u) => [u.itemId, u.action]), [[item.id, "reveal"]]);
  assert.equal(d.usageLast30Days, 1);
  const actions = (await owner.api.activity({ action: "service_account." })).map((a) => a.action);
  for (const a of ["service_account.create", "service_account.rotate", "service_account.rotate_self", "service_account.expiry"]) assert.ok(actions.includes(a), a);
  await assert.rejects(call(member.api, "GET", `/api/admin/service-accounts/${ci.id}`), status(403));
});

await step("deleting ends it for good", async () => {
  await owner.api.deleteServiceAccount(ci.id);
  await assert.rejects(signIn(creds), status(401));
});

fs.rmSync(work, { recursive: true, force: true });
console.log(`\n${passed} passed`);
