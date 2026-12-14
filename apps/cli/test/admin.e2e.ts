/**
 * End-to-end test of the admin commands (opw user, opw group) and of your own shell plugins, against a running server.
 *
 *   node --experimental-strip-types --no-warnings test/admin.e2e.ts \
 *     --server http://127.0.0.1:3531 --data <server data dir> [--cli "node dist/opw.mjs"] [--tmp <dir>]
 *
 * What the CLI writes is checked the way the web app would read it: members open vaults with the sync and decryption
 * the web app uses, and the web admin console's own key code (apps/web/src/components/admin/keys.ts, bundled here with
 * only its browser key-pin dialog replaced) works on the CLI's groups and the other way round.
 */
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import * as esbuild from "esbuild";
import {
  ApiClient,
  KeyRing,
  KeyTrust,
  applySync,
  createAccountMaterial,
  generateSecretKey,
  groupAad,
  login,
  newVaultRecord,
  openSharedPrivateKey,
  pinSubject,
  randomBytes,
  toB64Url,
  utf8,
  type GroupInfo,
  type Item,
  type MemberInfo,
  type PublicKeyJwk,
} from "../../../packages/core/src/index.ts";
import { createAccount, json, mkTemp, ok, runCli, type Runner, type TestAccount } from "./e2e-lib.ts";

const here = path.dirname(fileURLToPath(import.meta.url));
const repo = path.resolve(here, "../../..");
const arg = (name: string, def?: string) => {
  const i = process.argv.indexOf(`--${name}`);
  return i !== -1 ? process.argv[i + 1] : def;
};
const SERVER = arg("server", process.env.E2E_SERVER ?? "http://127.0.0.1:3410")!;
const DATA = arg("data", process.env.E2E_DATA);
if (!DATA) throw new Error("--data <server data dir> is required (sign-up emails are read from its outbox)");
const CLI = (arg("cli", process.env.E2E_CLI) ?? `node ${path.join(here, "..", "dist", "opw.mjs")}`).split(" ");
const SCRATCH = arg("tmp", path.join(os.tmpdir(), "opw-cli-e2e"))!;
fs.mkdirSync(SCRATCH, { recursive: true });
const work = mkTemp(SCRATCH, "admin");

const run = Date.now().toString(36);
let passed = 0;
const started = Date.now();
async function step(name: string, fn: () => Promise<void>) {
  const t = Date.now();
  await fn();
  passed++;
  const secs = (Date.now() - t) / 1000;
  console.log(`  ✓ ${name}${secs > 2 ? ` (${secs.toFixed(1)}s)` : ""}`);
}

// ───────────────────────────── the web admin console's key code ─────────────────────────────

/** The functions used here (the web app's path aliases keep its source out of this package's type check). */
interface WebContext {
  api: ApiClient;
  me: { id: string; accountId: string };
  keys: TestAccount["keys"];
  vaultKeys: Map<string, CryptoKey>;
}
interface WebKeys {
  setUpGroupKeys(ctx: WebContext, g: GroupInfo, members: MemberInfo[]): Promise<GroupInfo>;
  setUpRecovery(ctx: WebContext, members: MemberInfo[]): Promise<unknown>;
  createGroupWithKeys(ctx: WebContext, input: { name: string; description: string; memberIds: string[] }, members: MemberInfo[]): Promise<GroupInfo>;
  saveGroupMembers(ctx: WebContext, g: GroupInfo, memberIds: string[], members: MemberInfo[]): Promise<GroupInfo>;
  myGroupKey(ctx: WebContext, g: GroupInfo): Promise<CryptoKey | null>;
  openRecovery(ctx: WebContext): Promise<unknown>;
}
async function loadWebKeys(): Promise<WebKeys> {
  const core = pathToFileURL(path.join(repo, "packages/core/src/index.ts")).href;
  const outfile = path.join(work, "web-admin-keys.mjs");
  await esbuild.build({
    entryPoints: [path.join(repo, "apps/web/src/components/admin/keys.ts")],
    outfile,
    bundle: true,
    format: "esm",
    platform: "node",
    logLevel: "warning",
    plugins: [
      {
        name: "web-in-node",
        setup(b) {
          // the same core module as this test, so key handles are shared
          b.onResolve({ filter: /^@openpassword\/core$/ }, () => ({ path: core, external: true }));
          b.onResolve({ filter: /^@\/lib\/key-trust$/ }, () => ({ path: "key-trust", namespace: "stub" }));
          b.onLoad({ filter: /.*/, namespace: "stub" }, () => ({
            contents: `import { importPublicKey } from "@openpassword/core";
              export const trustedPublicKey = (_who, _subject, _name, jwk) => importPublicKey(jwk);
              export const keyTrust = () => ({ set: async () => {} });`,
            resolveDir: repo,
          }));
        },
      },
    ],
  });
  return import(pathToFileURL(outfile).href) as Promise<WebKeys>;
}
const web = await loadWebKeys();

// ───────────────────────────── accounts and helpers ─────────────────────────────

const PASSWORD = "correct horse battery staple 42";
const lines = (...l: string[]) => l.join("\n") + "\n";
const newEnv = (name: string): NodeJS.ProcessEnv => ({
  PATH: process.env.PATH,
  HOME: work,
  OPENPASSWORD_CONFIG_DIR: path.join(work, name),
  OPENPASSWORD_KEYCHAIN: "0",
  NO_COLOR: "1",
  OPENPASSWORD_TIMEOUT_MS: "15000",
  TMPDIR: work,
});

async function cliFor(a: TestAccount, name: string): Promise<Runner> {
  const r: Runner = { command: CLI, env: newEnv(name) };
  const res = await ok(r, ["signin", "--server", SERVER, "--email", a.email], { input: lines(a.secretKey, a.password) });
  const m = /^export (OPENPASSWORD_SESSION_[A-Za-z0-9_]+)="([^"]+)"$/m.exec(res.stdout);
  assert.ok(m, res.stdout);
  r.env[m[1]] = m[2];
  return r;
}

/** Creates an account from an invitation link, as the sign-up page does. */
async function join(link: string, email: string): Promise<TestAccount> {
  const token = new URL(link).searchParams.get("invite");
  assert.ok(token, link);
  assert.ok(link.startsWith(`${SERVER}/signup?invite=`), link);
  const api = new ApiClient({ baseUrl: SERVER });
  const secretKey = generateSecretKey();
  const m = await createAccountMaterial(email, PASSWORD, secretKey);
  const v = await newVaultRecord({ name: "Personal", description: "", icon: "personal", color: "#4f7cff" }, "personal", m.keys.publicKey);
  const s = await api.signup({
    inviteToken: token,
    user: { name: email.split("@")[0], email },
    salt: m.salt,
    iterations: m.iterations,
    verifier: m.verifier,
    keyset: m.keyset,
    vault: { id: v.record.id, encAttrs: v.record.encAttrs, encVaultKey: v.record.encVaultKey },
    deviceName: "admin e2e",
  });
  api.token = s.token;
  return { server: SERVER, email, password: PASSWORD, secretKey, userId: s.user.id, personalVaultId: v.record.id, api, keys: m.keys };
}

/** What this person can open, decrypted as the web app does it: item titles, sorted. */
async function opens(a: TestAccount): Promise<string[]> {
  const state = await applySync(new KeyRing(a.keys), await a.api.sync(), {}, true);
  return Object.values<Item>(state.items).map((i) => i.title).sort();
}

const alice = await createAccount(SERVER, DATA, `adm-alice-${run}@example.com`, PASSWORD);
await alice.api.updatePolicies({ autoLockMinutes: 1440 });
const cli = await cliFor(alice, "alice");
const accountId = (await alice.api.adminMembers())[0].accountId;

/** The web console's KeyContext for someone. */
async function ctxOf(a: TestAccount) {
  const ring = new KeyRing(a.keys);
  await applySync(ring, await a.api.sync(), {}, true);
  return { api: a.api, me: { id: a.userId, accountId }, keys: a.keys, vaultKeys: ring.vaultKeys };
}
const member = async (email: string): Promise<MemberInfo | undefined> => (await alice.api.adminMembers()).find((m) => m.email === email);
const group = async (name: string): Promise<GroupInfo> => {
  const g = (await alice.api.groups()).find((x) => x.name === name);
  assert.ok(g, `group ${name}`);
  return g;
};
/** Puts a different key in the CLI's memory of someone, as if the server now showed another one. */
async function changeRememberedKey(userId: string, other: PublicKeyJwk) {
  const file = path.join(work, "alice", "keypins", `${alice.userId}.json`);
  const trust = new KeyTrust(
    {
      read: () => (fs.existsSync(file) ? (JSON.parse(fs.readFileSync(file, "utf8")) as { pins: string }).pins : null),
      write: (pins) => {
        fs.mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 });
        fs.writeFileSync(file, JSON.stringify({ pins }), { mode: 0o600 });
      },
    },
    alice.keys.symKey,
    alice.userId,
  );
  await trust.set(pinSubject.user(userId), other, false);
}

const email = (name: string) => `adm-${name}-${run}@example.com`;
let bob: TestAccount, carol: TestAccount, dave: TestAccount, eve: TestAccount;
let carolCli: Runner;

// shared vaults: one for everyone, one for Team Members (set up with keys by the web console's code)
const everyone = await newVaultRecord({ name: "Everyone", description: "", icon: "vault", color: "#4f7cff" }, "everyone", alice.keys.publicKey);
await alice.api.createVault(everyone.record);
await ok(cli, ["sync"]);
await ok(cli, ["item", "create", "--category", "login", "--vault", "Everyone", "--title", "Wifi", "username=office"]);
await web.setUpGroupKeys(await ctxOf(alice), await group("Team Members"), await alice.api.adminMembers());
await ok(cli, ["vault", "create", "Team"]);
await ok(cli, ["vault", "group", "grant", "Team", "--group", "Team Members"]);
await ok(cli, ["item", "create", "--category", "login", "--vault", "Team", "--title", "Printer", "username=print"]);

// ───────────────────────────── invitations and confirming ─────────────────────────────

await step("user invite prints a sign-up link; invitation list and revoke", async () => {
  const res = await ok(cli, ["user", "invite", email("bob")]);
  assert.match(res.stdout, new RegExp(`^${SERVER}/signup\\?invite=[A-Za-z0-9_-]+\\n$`), "only the link on stdout");
  bob = await join(res.stdout.trim(), email("bob"));
  const r = await json<{ role: string; link: string; emailed: boolean }>(cli, ["user", "invite", email("nobody"), "--role", "admin"]);
  assert.equal(r.role, "admin");
  const pending = await json<{ email: string; acceptedAt: string | null }[]>(cli, ["user", "invitation", "list"]);
  assert.deepEqual(pending.map((i) => i.email), [email("nobody")]);
  assert.deepEqual((await json<{ email: string }[]>(cli, ["user", "invitation", "list", "--accepted"])).map((i) => i.email), [email("bob")]);
  assert.match((await ok(cli, ["user", "invitation", "list", "--all"])).stdout, /ACCEPTED/);
  assert.equal((await runCli(cli, ["user", "invite", email("bob")])).code, 6, "already has an account");
  await ok(cli, ["user", "invitation", "revoke", email("nobody")]);
  assert.deepEqual(await json<unknown[]>(cli, ["user", "invitation", "list"]), []);
  assert.equal((await runCli(cli, ["user", "invitation", "revoke", email("nobody")])).code, 4);
});

await step("user confirm shares the Everyone vaults and the Team Members key: the person can open them", async () => {
  assert.deepEqual(await opens(bob), [], "nothing before confirmation");
  const invited = await json<{ email: string; state: string }[]>(cli, ["user", "list", "--state", "invited"]);
  assert.deepEqual(invited.map((m) => [m.email, m.state]), [[email("bob"), "invited"]]);
  assert.match((await ok(cli, ["user", "list"])).stdout, /waiting for confirmation/);
  const r = await json<{ state: string; sharedVaults: number; teamMembersKey: boolean; fingerprint: string }[]>(cli, ["user", "confirm", email("bob")]);
  assert.deepEqual([r[0].state, r[0].sharedVaults, r[0].teamMembersKey], ["active", 2, true]);
  assert.match(r[0].fingerprint, /^([0-9A-F]{4} ){7}[0-9A-F]{4}$/);
  assert.deepEqual(await opens(bob), ["Printer", "Wifi"]);
  assert.equal((await runCli(cli, ["user", "confirm", email("bob")])).code, 6, "already confirmed");
  assert.equal((await runCli(cli, ["user", "confirm"])).code, 2);
  assert.equal((await runCli(cli, ["user", "confirm", "--all", email("bob")])).code, 2);
  assert.match((await ok(cli, ["user", "confirm", "--all"])).stderr, /Nobody is waiting/);
});

await step("user confirm --all, user get", async () => {
  await web.setUpRecovery(await ctxOf(alice), await alice.api.adminMembers());
  carol = await join((await ok(cli, ["user", "invite", email("carol")])).stdout.trim(), email("carol"));
  const r = await json<{ email: string }[]>(cli, ["user", "confirm", "--all"]);
  assert.deepEqual(r.map((x) => x.email), [email("carol")]);
  assert.deepEqual(await opens(carol), ["Printer", "Wifi"]);
  const u = await json<{ email: string; role: string; fingerprint: string; keyChanged: boolean; groups: { name: string }[]; vaults: { name: string | null; personal: boolean }[] }>(cli, ["user", "get", email("carol")]);
  assert.deepEqual([u.email, u.role, u.keyChanged], [email("carol"), "member", false]);
  assert.deepEqual(u.groups.map((g) => g.name), ["Team Members"]);
  assert.ok(u.vaults.some((v) => v.name === "Everyone") && u.vaults.some((v) => v.personal));
  assert.match((await ok(cli, ["user", "get", "adm-carol-" + run + "@EXAMPLE.com"])).stdout, /their Personal vault/);
});

// ───────────────────────────── groups ─────────────────────────────

await step("group create: members open a vault granted to it; the web console's code opens its keys", async () => {
  const id = (await ok(cli, ["group", "create", "Engineering", "--description", "Builds things", "--member", email("bob"), "--member", email("carol")])).stdout.trim();
  await ok(cli, ["vault", "create", "Eng"]);
  await ok(cli, ["vault", "group", "grant", "Eng", "--group", "Engineering", "--permission", "edit"]);
  await ok(cli, ["item", "create", "--category", "login", "--vault", "Eng", "--title", "CI", "username=ci"]);
  assert.deepEqual(await opens(bob), ["CI", "Printer", "Wifi"]);
  assert.deepEqual(await opens(carol), ["CI", "Printer", "Wifi"]);
  const g = await group("Engineering");
  assert.equal(g.id, id);
  await openSharedPrivateKey((await web.myGroupKey(await ctxOf(alice), g))!, g.encPrivateKey!, groupAad(id));
  const got = await json<{ youHoldKey: boolean; vaultAccess: boolean; members: { email: string; holdsKey: boolean }[]; vaults: { name: string }[]; missingKey: string[] }>(cli, ["group", "get", "engineering"]);
  assert.deepEqual([got.youHoldKey, got.vaultAccess, got.vaults.map((v) => v.name), got.missingKey], [true, true, ["Eng"], []]);
  assert.deepEqual(got.members.map((m) => [m.email, m.holdsKey]).sort(), [[email("bob"), true], [email("carol"), true]]);
  assert.match((await ok(cli, ["group", "get", id])).stdout, /Builds things/);
  assert.match((await ok(cli, ["group", "list"])).stdout, /Engineering/);
  assert.equal((await json<{ name: string; members: number }[]>(cli, ["group", "list"])).find((x) => x.name === "Engineering")!.members, 2);
  assert.equal((await runCli(cli, ["group", "create", "engineering"])).code, 6, "same name");
});

await step("group user remove and add: access goes and comes back", async () => {
  await ok(cli, ["group", "user", "remove", "Engineering", "--user", email("bob")]);
  assert.deepEqual(await opens(bob), ["Printer", "Wifi"]);
  assert.ok(!(await group("Engineering")).keyHolderIds.includes(bob.userId), "their copy of the group key is gone");
  assert.equal((await runCli(cli, ["group", "user", "remove", "Engineering", "--user", email("bob")])).code, 4);
  await ok(cli, ["group", "user", "add", "Engineering", "--user", email("bob")]);
  assert.deepEqual(await opens(bob), ["CI", "Printer", "Wifi"]);
  assert.match((await ok(cli, ["group", "user", "add", "Engineering", "--user", email("bob")])).stderr, /Already in/);
  const list = await json<{ email: string; holdsKey: boolean }[]>(cli, ["group", "user", "list", "Engineering"]);
  assert.deepEqual(list.map((m) => m.email).sort(), [email("bob"), email("carol")]);
});

await step("the web console and the CLI work on each other's groups", async () => {
  // web changes the members of the CLI's group
  const before = await group("Engineering");
  await web.saveGroupMembers(await ctxOf(alice), before, [bob.userId], await alice.api.adminMembers());
  assert.deepEqual(await opens(carol), ["Printer", "Wifi"]);
  await web.saveGroupMembers(await ctxOf(alice), await group("Engineering"), [bob.userId, carol.userId], await alice.api.adminMembers());
  assert.deepEqual(await opens(carol), ["CI", "Printer", "Wifi"]);
  // the CLI adds people to the web's group
  await web.createGroupWithKeys(await ctxOf(alice), { name: "Design", description: "", memberIds: [] }, await alice.api.adminMembers());
  await ok(cli, ["group", "user", "add", "Design", "--user", email("bob")]);
  await ok(cli, ["vault", "create", "Brand"]);
  await ok(cli, ["vault", "group", "grant", "Brand", "--group", "Design"]);
  await ok(cli, ["item", "create", "--category", "login", "--vault", "Brand", "--title", "Fonts", "username=type"]);
  assert.ok((await opens(bob)).includes("Fonts"));
});

await step("group rename, edit, delete; built-in groups are refused", async () => {
  await ok(cli, ["group", "rename", "Design", "Brand team"]);
  await ok(cli, ["group", "edit", "Brand team", "--description", "Look and feel"]);
  assert.equal((await group("Brand team")).description, "Look and feel");
  assert.equal((await runCli(cli, ["group", "rename", "Brand team", "Engineering"])).code, 6);
  assert.equal((await runCli(cli, ["group", "edit", "Brand team"])).code, 2);
  for (const args of [["group", "rename", "Owners", "x"], ["group", "delete", "Team Members"], ["group", "user", "add", "Administrators", "--user", email("bob")], ["group", "user", "remove", "Team Members", "--user", email("bob")]]) {
    assert.equal((await runCli(cli, args)).code, 6, args.join(" "));
  }
  await ok(cli, ["group", "delete", "Brand team"]);
  assert.ok(!(await opens(bob)).includes("Fonts"));
  assert.equal((await runCli(cli, ["group", "get", "Brand team"])).code, 4);
});

// ───────────────────────────── roles and state ─────────────────────────────

await step("set-role admin hands over the recovery key and every group key", async () => {
  await ok(cli, ["group", "create", "Ops"]);
  const r = await json<{ role: string; managerKeys: { recovery: boolean; groups: number; skipped: string[] } }>(cli, ["user", "set-role", email("carol"), "admin"]);
  assert.deepEqual([r.role, r.managerKeys.recovery, r.managerKeys.skipped], ["admin", true, []]);
  assert.equal(r.managerKeys.groups, 1, "only Ops: she already held the keys of her own groups");
  const ctx = await ctxOf(carol);
  await web.openRecovery(ctx);
  for (const g of (await carol.api.groups()).filter((x) => x.publicKey)) {
    const key = await web.myGroupKey(ctx, g);
    assert.ok(key, `carol holds ${g.name}`);
    await openSharedPrivateKey(key, g.encPrivateKey!, groupAad(g.id));
  }
  assert.match((await ok(cli, ["user", "set-role", email("carol"), "admin"])).stderr, /already admin/);
});

await step("an admin confirms from the CLI; the server's role rules apply", async () => {
  carolCli = await cliFor(carol, "carol");
  dave = await join((await ok(carolCli, ["user", "invite", email("dave")])).stdout.trim(), email("dave"));
  // carol can't manage the Everyone vault, so she can't hand it out; the Team Members key she can
  assert.match((await ok(carolCli, ["user", "confirm", email("dave")])).stderr, /didn't get Everyone, because you can't manage it/);
  assert.deepEqual(await opens(dave), ["Printer"]);
  await ok(cli, ["vault", "user", "grant", "Everyone", "--user", email("dave")]);

  const refused = async (r: Runner, args: string[], why: RegExp, code = 6) => {
    const res = await runCli(r, args);
    assert.equal(res.code, code, `${args.join(" ")}: ${res.stderr}`);
    assert.match(res.stderr, why, args.join(" "));
  };
  await refused(carolCli, ["user", "set-role", alice.email, "member"], /Only owners/);
  await refused(carolCli, ["user", "suspend", alice.email], /Only owners/);
  await refused(carolCli, ["user", "remove", alice.email, "--yes"], /Only owners/);
  await refused(carolCli, ["user", "invite", email("boss"), "--role", "owner"], /Only owners/);
  await refused(cli, ["user", "set-role", alice.email, "member", "--yes"], /at least one owner/);
  await refused(cli, ["user", "set-role", alice.email, "member"], /--yes/, 2);
  await refused(cli, ["user", "suspend", alice.email], /suspend yourself/, 2);
  await refused(cli, ["user", "remove", alice.email, "--yes"], /yourself/, 2);
  await refused(cli, ["user", "set-role", email("dave"), "guest"], /Members can't be made guests/);
  await refused(cli, ["user", "set-role", email("dave"), "root"], /Unknown role/, 2);
  assert.equal((await member(alice.email))!.role, "owner");
});

await step("a member is refused, and so is a service account", async () => {
  const daveCli = await cliFor(dave, "dave");
  for (const args of [["user", "list"], ["group", "list"], ["user", "invite", email("x")], ["group", "create", "Mine"]]) {
    const res = await runCli(daveCli, args);
    assert.equal(res.code, 6, `${args.join(" ")}: ${res.stderr}`);
    assert.match(res.stderr, /Administrator access required/);
  }
  const svcEmail = `svc-adm-${run}@service.openpassword.local`;
  const secretKey = generateSecretKey();
  const password = toB64Url(randomBytes(30));
  const m = await createAccountMaterial(svcEmail, password, secretKey);
  await alice.api.createServiceAccount({ name: "CI", email: svcEmail, salt: m.salt, iterations: m.iterations, verifier: m.verifier, keyset: m.keyset });
  const token = "opw_sa_" + toB64Url(utf8(JSON.stringify({ v: 1, url: SERVER, email: svcEmail, secretKey, password })));
  const svc: Runner = { command: CLI, env: { ...newEnv("svc"), OPENPASSWORD_SERVICE_ACCOUNT_TOKEN: token } };
  for (const args of [["user", "list"], ["user", "confirm", "--all"], ["group", "list"], ["group", "create", "Bots"]]) {
    const res = await runCli(svc, [...args, "--format", "json"]);
    assert.equal(res.code, 6, `${args.join(" ")}: ${res.stderr}`);
    assert.match((JSON.parse(res.stderr) as { error: { message: string } }).error.message, /Service accounts can't manage/);
  }
  assert.ok(!(await member(svcEmail)), "service accounts aren't people");
});

await step("suspend and reactivate", async () => {
  await ok(cli, ["user", "suspend", email("dave")]);
  await assert.rejects(dave.api.sync(), "signed out");
  assert.deepEqual((await json<{ email: string }[]>(cli, ["user", "list", "--state", "suspended"])).map((m) => m.email), [email("dave")]);
  assert.match((await ok(cli, ["user", "suspend", email("dave")])).stderr, /already suspended/);
  assert.equal((await json<{ state: string }>(cli, ["user", "reactivate", email("dave")])).state, "active");
  const api = new ApiClient({ baseUrl: SERVER });
  await login(api, { email: dave.email, secretKey: dave.secretKey, password: dave.password }, "admin e2e");
  dave.api = api;
});

// ───────────────────────────── changed keys ─────────────────────────────

await step("a public key that changed stops confirm, group add and promotion until accepted", async () => {
  const carolKey = (await member(email("carol")))!.publicKey!;
  await changeRememberedKey(dave.userId, carolKey);
  const add = await runCli(cli, ["group", "user", "add", "Engineering", "--user", email("dave")]);
  assert.equal(add.code, 130, add.stderr);
  assert.match(add.stderr, /public key of .*dave.* changed/i);
  assert.ok(!(await group("Engineering")).memberIds.includes(dave.userId), "nothing changed");
  const promote = await runCli(cli, ["user", "set-role", email("dave"), "admin"]);
  assert.equal(promote.code, 130, promote.stderr);
  assert.equal((await member(email("dave")))!.role, "member", "the role didn't change either");
  assert.equal((await json<{ keyChanged: boolean }>(cli, ["user", "get", email("dave")])).keyChanged, true);
  await ok(cli, ["group", "user", "add", "Engineering", "--user", email("dave"), "--accept-changed-key"]);
  assert.deepEqual(await opens(dave), ["CI", "Printer", "Wifi"]);

  eve = await join((await ok(cli, ["user", "invite", email("eve")])).stdout.trim(), email("eve"));
  await changeRememberedKey(eve.userId, carolKey);
  const confirm = await runCli(cli, ["user", "confirm", email("eve")]);
  assert.equal(confirm.code, 130, confirm.stderr);
  assert.equal((await member(email("eve")))!.state, "invited");
  assert.equal((await runCli(cli, ["group", "user", "add", "Engineering", "--user", email("eve")])).code, 6, "not confirmed yet");
  assert.equal((await runCli(cli, ["user", "suspend", email("eve")])).code, 6);
  await ok(cli, ["user", "confirm", email("eve"), "--accept-changed-key"]);
  assert.deepEqual(await opens(eve), ["Printer", "Wifi"]);
});

await step("guests: confirmed with nothing, and can't join groups", async () => {
  const guest = await join((await ok(cli, ["user", "invite", email("gus"), "--role", "guest"])).stdout.trim(), email("gus"));
  const r = await json<{ role: string; sharedVaults: number }[]>(cli, ["user", "confirm", email("gus")]);
  assert.deepEqual([r[0].role, r[0].sharedVaults], ["guest", 0]);
  assert.deepEqual(await opens(guest), []);
  const res = await runCli(cli, ["group", "user", "add", "Engineering", "--user", email("gus")]);
  assert.equal(res.code, 6, res.stderr);
  assert.match(res.stderr, /guest/);
});

await step("user remove asks for --yes in scripts", async () => {
  const res = await runCli(cli, ["user", "remove", email("dave")]);
  assert.equal(res.code, 2, res.stderr);
  assert.ok(await member(email("dave")));
  await ok(cli, ["user", "remove", email("dave"), "--yes"]);
  assert.ok(!(await member(email("dave"))));
  assert.equal((await runCli(cli, ["user", "get", email("dave")])).code, 4);
});

// ───────────────────────────── your own shell plugins ─────────────────────────────

const bin = path.join(work, "bin");
const runtimeDir = path.join(work, "runtime");
fs.mkdirSync(bin);
fs.mkdirSync(runtimeDir, { mode: 0o700 });
// reports what it was given; "wait" keeps running until signalled
fs.writeFileSync(
  path.join(bin, "acmectl"),
  `#!${process.execPath}
const fs = require("node:fs");
const f = process.env.ACME_CONFIG;
console.log(JSON.stringify({ token: process.env.ACME_TOKEN, url: process.env.ACME_URL ?? null, path: f, content: fs.readFileSync(f, "utf8"), mode: fs.statSync(f).mode & 0o777, session: Object.keys(process.env).filter((k) => k.startsWith("OPENPASSWORD_SESSION_")) }));
if (process.argv[2] === "wait") setInterval(() => {}, 1000);
else process.exit(Number(process.argv[2] ?? 0));
`,
  { mode: 0o755 },
);

await step("plugin create, init and run: variables and a temporary secret file that goes away", async () => {
  cli.env.PATH = `${bin}${path.delimiter}${process.env.PATH}`;
  cli.env.XDG_RUNTIME_DIR = runtimeDir;
  const attached = path.join(work, "acme.yml");
  fs.writeFileSync(attached, "cluster: prod\n");
  await ok(cli, ["item", "create", "--category", "api-credential", "--vault", "Eng", "--title", "Acme", "credential=acme-secret-1", `Files.config[file]=${attached}`]);
  await ok(cli, ["plugin", "create", "acme", "--name", "Acme CLI", "--command", "acmectl", "--env", "ACME_TOKEN=credential", "--env", "ACME_CONFIG=config", "--file", "ACME_CONFIG=config.yml", "--env", "ACME_URL=url", "--optional", "ACME_URL", "--plain", "ACME_URL"]);
  assert.equal((await runCli(cli, ["plugin", "create", "acme", "--env", "X=y"])).code, 6, "exists");
  for (const args of [["plugin", "create", "evil", "--env", "LD_PRELOAD=credential"], ["plugin", "create", "evil", "--env", "T=x", "--command", "a;b"], ["plugin", "create", "gh", "--env", "T=x"], ["plugin", "create", "evil"]]) {
    assert.equal((await runCli(cli, args)).code, 2, args.join(" "));
  }
  const listed = (await json<{ id: string; custom: string | null }[]>(cli, ["plugin", "list"])).find((p) => p.id === "acme")!;
  assert.ok(listed.custom?.endsWith("acme.json"));
  if (process.platform !== "win32") assert.equal(fs.statSync(listed.custom!).mode & 0o077, 0);
  await ok(cli, ["plugin", "init", "acme", "--item", "Acme"]);
  assert.match(fs.readFileSync(path.join(work, "alice", "plugins.sh"), "utf8"), /alias acmectl='.* plugin run -- acmectl'/);
  if (process.platform === "win32") return;
  const r = await ok(cli, ["plugin", "run", "--", "acmectl", "3"], { code: 3 });
  const got = JSON.parse(r.stdout) as { token: string; url: null; path: string; content: string; mode: number; session: string[] };
  assert.deepEqual([got.token, got.url, got.content, got.mode, got.session], ["acme-secret-1", null, "cluster: prod\n", 0o600, []]);
  assert.ok(got.path.startsWith(runtimeDir) && got.path.endsWith("/config.yml"), got.path);
  assert.deepEqual(fs.readdirSync(runtimeDir), [], "removed when the tool exited");

  // a signal to opw stops the tool and still removes the file
  const child = spawn(CLI[0], [...CLI.slice(1), "plugin", "run", "--", "acmectl", "wait"], { env: cli.env, stdio: ["ignore", "pipe", "inherit"] });
  await new Promise<void>((resolve) => child.stdout.once("data", () => resolve()));
  assert.equal(fs.readdirSync(runtimeDir).length, 1);
  child.kill("SIGTERM");
  await new Promise<void>((resolve) => child.once("close", () => resolve()));
  assert.deepEqual(fs.readdirSync(runtimeDir), []);

  // --create: a new item from prompts, the file variable as an attachment
  await ok(cli, ["plugin", "init", "acme", "--create", "--title", "Acme new", "--vault", "Eng"], { input: lines("acme-secret-2", attached, "") });
  const made = JSON.parse((await ok(cli, ["plugin", "run", "--", "acmectl"])).stdout) as { token: string; content: string };
  assert.deepEqual([made.token, made.content], ["acme-secret-2", "cluster: prod\n"]);
  assert.deepEqual(fs.readdirSync(runtimeDir), []);

  const missing = await runCli(cli, ["plugin", "run", "--plugin", "acme", "--", "no-such-tool"]);
  assert.equal(missing.code, 127);
  assert.deepEqual(fs.readdirSync(runtimeDir), []);
});

await step("a definition others can change is refused; plugin delete removes it and its setup", async () => {
  const file = path.join(work, "alice", "plugins.d", "acme.json");
  if (process.platform !== "win32") {
    fs.chmodSync(file, 0o666);
    const r = await runCli(cli, ["plugin", "run", "--", "acmectl"]);
    assert.equal(r.code, 2, r.stderr);
    assert.match(r.stderr, /changed by other users/);
    assert.match((await ok(cli, ["plugin", "list"])).stderr, /"acme" was refused/);
    assert.equal((await runCli(cli, ["plugin", "init", "acme", "--item", "Acme"])).code, 2);
    assert.match((await ok(cli, ["plugin", "inspect"])).stderr, /definition is gone or was refused/);
    // importing one is just as strict
    const loose = path.join(work, "loose.json");
    fs.copyFileSync(file, loose);
    fs.chmodSync(loose, 0o666);
    assert.equal((await runCli(cli, ["plugin", "create", "--from", loose, "--force"])).code, 2);
    fs.chmodSync(loose, 0o600);
    await ok(cli, ["plugin", "create", "--from", loose, "--force"]);
  }
  await ok(cli, ["plugin", "delete", "acme"]);
  assert.ok(!fs.existsSync(file));
  assert.doesNotMatch(fs.readFileSync(path.join(work, "alice", "plugins.sh"), "utf8"), /acmectl/);
  assert.equal((await runCli(cli, ["plugin", "delete", "acme"])).code, 4);
  assert.equal((await runCli(cli, ["plugin", "delete", "../../config"])).code, 4);
  assert.equal((await runCli(cli, ["plugin", "delete", "gh"])).code, 2);
});

await step("shell completion knows the new commands", async () => {
  const bash = (await ok(cli, ["completion", "bash"])).stdout;
  for (const word of ["'user'", "'user invitation'", "'group user'", "'plugin create'", "set-role", "--accept-changed-key"]) assert.ok(bash.includes(word), word);
  assert.match((await ok(cli, ["user", "--help"])).stdout, /confirm/);
});

console.log(`\n${passed} passed in ${((Date.now() - started) / 1000).toFixed(1)}s`);
