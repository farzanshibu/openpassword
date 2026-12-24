/**
 * End-to-end test of `opw provisioning google sync`: a stand-in for Google (google-mock.ts) and a real OpenPassword
 * server.
 *
 *   node --experimental-strip-types --no-warnings test/provisioning.e2e.ts \
 *     --server http://127.0.0.1:3410 --data <server data dir> [--cli "node dist/opw.mjs"] [--tmp <dir>]
 */
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { ApiClient, createAccountMaterial, generateSecretKey, newVaultRecord } from "../../../packages/core/src/index.ts";
import { createAccount, mkTemp, ok, runCli, type Runner } from "./e2e-lib.ts";
import { GoogleMock } from "./google-mock.ts";

const here = path.dirname(fileURLToPath(import.meta.url));
const arg = (name: string, def?: string) => {
  const i = process.argv.indexOf(`--${name}`);
  return i !== -1 ? process.argv[i + 1] : def;
};
const SERVER = arg("server", process.env.E2E_SERVER ?? "http://127.0.0.1:3410")!;
const DATA = arg("data", process.env.E2E_DATA)!;
if (!DATA) throw new Error("--data <server data dir> is required (emails are read from its outbox)");
const CLI = (arg("cli", process.env.E2E_CLI) ?? `node ${path.join(here, "..", "dist", "opw.mjs")}`).split(" ");
const work = mkTemp(arg("tmp", path.join(os.tmpdir(), "opw-provisioning-e2e"))!, "google");
const run = Date.now().toString(36);
const domain = `g${run}.example.com`;
const mail = (n: string) => `${n}@${domain}`;

let passed = 0;
async function step(name: string, fn: () => Promise<void>) {
  await fn();
  passed++;
  console.log(`  ✓ ${name}`);
}

const owner = await createAccount(SERVER, DATA, mail("owner"), "correct horse battery staple 42");
const { token } = await owner.api.createScimToken({ expiresInDays: 30 });
const google = await new GoogleMock().start();
google.admin = mail("owner");
process.on("exit", () => google.stop());

const secret = (name: string, content: string) => {
  const p = path.join(work, name);
  fs.writeFileSync(p, content, { mode: 0o600 });
  return p;
};
const keyPath = secret("key.json", google.keyFile);
const tokenPath = secret("scim-token", token + "\n");
const PEM_LINE = JSON.parse(google.keyFile).private_key.split("\n")[1] as string;
const cli: Runner = {
  command: CLI,
  env: { PATH: process.env.PATH, HOME: work, OPENPASSWORD_CONFIG_DIR: path.join(work, "config"), OPENPASSWORD_KEYCHAIN: "0", NO_COLOR: "1", OPENPASSWORD_TEST_GOOGLE_URL: google.url, OPENPASSWORD_SERVER: SERVER, OPENPASSWORD_GOOGLE_ADMIN: google.admin, OPENPASSWORD_GOOGLE_KEY: keyPath, OPENPASSWORD_SCIM_TOKEN: tokenPath },
};
interface Result {
  dryRun: boolean;
  people: { action: string; email: string }[];
  groups: { action: string; name: string; newName?: string; add: string[]; remove: string[] }[];
  managed: number;
  skipped: { who: string; reason: string }[];
  failed: { who: string; reason: string }[];
}
const noSecrets = (r: { stdout: string; stderr: string }) => {
  for (const s of [token, PEM_LINE, "ya29."]) assert.ok(!(r.stdout + r.stderr).includes(s), "a secret was printed");
};
async function sync(args: string[], o: { env?: NodeJS.ProcessEnv; code?: number } = {}): Promise<Result> {
  const r = await ok(cli, ["provisioning", "google", "sync", ...args, "--format", "json"], o);
  noSecrets(r);
  return JSON.parse(r.stdout) as Result;
}
const people = (r: Result) => r.people.map((p) => `${p.action} ${p.email.split("@")[0]}`).sort();

// eslint-disable-next-line @typescript-eslint/no-explicit-any
const scimGet = async (p: string): Promise<any> => (await fetch(`${SERVER}/scim/v2${p}`, { headers: { authorization: `Bearer ${token}` } })).json();
const user = async (n: string) => (await scimGet(`/Users?filter=${encodeURIComponent(`userName eq "${mail(n)}"`)}`)).Resources[0];
const members = async (name: string): Promise<string[]> =>
  ((await scimGet(`/Groups?filter=${encodeURIComponent(`displayName eq "${name}"`)}`)).Resources[0].members as { display: string }[]).map((m) => m.display.split("@")[0]).sort();
const outbox = () => fs.readdirSync(path.join(DATA, "outbox")).map((f) => fs.readFileSync(path.join(DATA, "outbox", f), "utf8"));

/** Accepts the invitation, as the person would. */
async function join(n: string) {
  const invite = outbox().filter((m) => m.toLowerCase().includes(`to: ${mail(n)}`)).at(-1)!.match(/invite=([\w-]+)/)![1];
  const m = await createAccountMaterial(mail(n), "another long password 77", generateSecretKey());
  const v = await newVaultRecord({ name: "Personal", description: "", icon: "personal", color: "#4f7cff" }, "personal", m.keys.publicKey);
  const api = new ApiClient({ baseUrl: SERVER });
  const s = await api.signup({ inviteToken: invite, user: { name: n, email: mail(n) }, salt: m.salt, iterations: m.iterations, verifier: m.verifier, keyset: m.keyset, vault: { id: v.record.id, encAttrs: v.record.encAttrs, encVaultKey: v.record.encVaultKey }, deviceName: "e2e" });
  api.token = s.token;
  return api;
}

const gUser = (n: string, extra = {}) => ({ id: `id-${n}`, primaryEmail: mail(n), name: { fullName: `${n[0].toUpperCase()}${n.slice(1)} Example` }, ...extra });
google.users = [gUser("owner"), gUser("ann"), gUser("bob"), gUser("cat"), gUser("dan"), gUser("eve"), gUser("old", { suspended: true })];
const member = (...ns: string[]) => ns.map((n) => ({ id: `id-${n}`, type: "USER" as const }));
const eng = { id: "grp1", email: mail("eng"), name: "Engineering", members: member("ann", "bob", "cat", "dan", "old") };
const ops = { id: "grp2", email: mail("ops"), name: "Ops", members: member("eve") };
google.groups = [eng, ops];

console.log(`opw provisioning e2e: ${CLI.join(" ")} → ${SERVER}`);

await step("options are checked, and secrets on the command line refused, before anything is contacted", async () => {
  google.requests = [];
  const refused = async (args: string[], env: NodeJS.ProcessEnv = {}, code = 2) => {
    const r = await runCli(cli, ["provisioning", "google", "sync", ...args], { env });
    assert.equal(r.code, code, r.stderr);
    noSecrets(r);
  };
  await refused([]);
  await refused(["--group", eng.email, "--all-groups"]);
  await refused(["--all-users", "--token", token]);
  await refused(["--all-users", "--key", google.keyFile]);
  await refused(["--all-users", "--key", "/nonexistent.json"], {}, 4);
  await refused(["--all-users"], { OPENPASSWORD_SCIM_TOKEN: secret("bad", "SECRETVALUE") });
  await refused(["--all-users", "--server", "http://vault.example.com"]);
  await refused(["--all-users", "--watch", "5s"]);
  await refused(["--all-users"], { OPENPASSWORD_TEST_GOOGLE_URL: "http://google.example" });
  assert.deepEqual(google.requests, []);
});

await step("--dry-run shows the changes and makes none", async () => {
  const r = await sync(["--group", eng.email, "--dry-run"]);
  assert.deepEqual(people(r), ["invite ann", "invite bob", "invite cat", "invite dan"]);
  assert.deepEqual(r.groups.map((g) => [g.action, g.name, g.add.length]), [["create", "Engineering", 4]]);
  assert.equal(await user("ann"), undefined);
  assert.equal((await scimGet("/Groups")).totalResults, 0);
});

await step("the first run invites the group's members and creates the group; the next has nothing to do", async () => {
  const r = await sync(["--group", eng.email]);
  assert.equal(r.people.length, 4);
  assert.deepEqual(r.failed, []);
  assert.deepEqual(await members("Engineering"), ["ann", "bob", "cat", "dan"]);
  assert.equal((await user("ann")).externalId, "google:id-ann");
  assert.ok(outbox().some((m) => m.toLowerCase().includes(`to: ${mail("ann")}`)));
  assert.equal(await user("old"), undefined, "suspended in Google: not invited");
  assert.equal(await user("eve"), undefined, "not in the group");
  const again = await sync(["--group", eng.email]);
  assert.deepEqual([again.people, again.groups], [[], []]);
  assert.match((await ok(cli, ["provisioning", "google", "sync", "--group", eng.email])).stderr, /up to date/);
});

const ann = await join("ann");
await step("someone suspended in Google is suspended here at once, and comes back", async () => {
  await ann.me();
  google.users.find((u) => u.id === "id-ann")!.suspended = true;
  assert.deepEqual(people(await sync(["--group", eng.email, "--max-suspend", "25"])), ["suspend ann"]);
  assert.equal((await user("ann")).active, false);
  await assert.rejects(ann.me(), "her session ended");
  assert.deepEqual(await members("Engineering"), ["ann", "bob", "cat", "dan"]);
  google.users.find((u) => u.id === "id-ann")!.suspended = false;
  assert.deepEqual(people(await sync(["--group", eng.email])), ["reactivate ann"]);
  assert.equal((await user("ann")).active, true);
  assert.equal((await user("ann")).externalId, "google:id-ann");
});

await step("someone suspended by hand stays suspended", async () => {
  const id = (await user("ann")).id;
  await owner.api.confirmMember(id, []);
  await owner.api.updateMember(id, { state: "suspended" });
  const r = await sync(["--group", eng.email]);
  assert.deepEqual(r.people, []);
  assert.deepEqual(r.skipped.map((s) => s.who), [mail("ann")]);
  assert.equal((await user("ann")).active, false);
  await owner.api.updateMember(id, { state: "active" });
});

await step("more suspensions than the limit: nothing changes, not even the other changes", async () => {
  eng.members = member("ann", "bob");
  ops.name = "Operations";
  const args = ["--group", eng.email, "--group", ops.email];
  const r = await runCli(cli, ["provisioning", "google", "sync", ...args]);
  assert.equal(r.code, 6, r.stderr);
  assert.match(r.stderr, /suspend 2 of 4/);
  assert.equal(await user("eve"), undefined);
  assert.deepEqual(await members("Engineering"), ["ann", "bob", "cat", "dan"]);
  assert.match((await ok(cli, ["provisioning", "google", "sync", ...args, "--dry-run"])).stderr, /would stop here/);
  assert.deepEqual(people(await sync([...args, "--max-suspend", "50"])), ["invite eve", "suspend cat", "suspend dan"]);
  assert.deepEqual(await members("Engineering"), ["ann", "bob"]);
  assert.deepEqual(await members("Operations"), ["eve"]);
});

await step("an error at Google, at any point, changes nothing", async () => {
  google.users.push(gUser("fay"));
  eng.members = member("fay");
  const args = ["provisioning", "google", "sync", "--all-groups", "--max-suspend", "100"];
  for (const f of [/token/, /users/, /groups$/, /grp2\/members/]) {
    google.faults = [{ path: f, status: 403 }];
    const r = await runCli(cli, args);
    assert.notEqual(r.code, 0, String(f));
    noSecrets(r);
  }
  assert.equal((await runCli(cli, ["provisioning", "google", "sync", "--group", "nope@example.com"])).code, 4);
  assert.equal((await runCli(cli, args, { env: { OPENPASSWORD_GOOGLE_ADMIN: "x@example.com" } })).code, 3);
  assert.equal(await user("fay"), undefined);
  assert.deepEqual(await members("Engineering"), ["ann", "bob"]);
  eng.members = member("ann", "bob");
});

await step("renames, a deleted group, a new name, and the owner, who can't be suspended", async () => {
  eng.name = "Platform";
  google.users.find((u) => u.id === "id-bob")!.name.fullName = "Robert Example";
  ops.members = member("eve", "owner");
  let r = await sync(["--all-groups"]);
  assert.deepEqual(people(r), ["update bob", "update owner"]);
  assert.deepEqual(await members("Platform"), ["ann", "bob"]);
  assert.equal((await user("bob")).displayName, "Robert Example");
  google.groups = [eng];
  r = await sync(["--all-groups", "--max-suspend", "50"]);
  assert.deepEqual(people(r), ["suspend eve", "suspend owner"]);
  assert.match(r.skipped.find((s) => s.who === mail("owner"))!.reason, /owner/);
  assert.equal((await user("owner")).active, true);
  assert.deepEqual(await members("Operations"), []);
  await owner.api.me();
  // let go of, so it doesn't count again
  r = await sync(["--all-groups", "--max-suspend", "0"]);
  assert.deepEqual([r.people, r.skipped], [[], []]);
});

await step("the key and token from opw:// references", async () => {
  const s = await ok(cli, ["signin", "--server", SERVER, "--email", owner.email], { input: `${owner.secretKey}\n${owner.password}\n` });
  const m = /^export (OPENPASSWORD_SESSION_[A-Za-z0-9_]+)="([^"]+)"$/m.exec(s.stdout)!;
  const env = { [m[1]]: m[2] };
  await ok(cli, ["document", "create", keyPath, "--title", "Google key", "--vault", "Personal"], { env });
  await ok(cli, ["item", "create", "--template", "-", "--vault", "Personal"], { env, input: JSON.stringify({ category: "api-credential", title: "SCIM", fields: [{ label: "credential", value: token }] }) });
  const doc = JSON.parse((await ok(cli, ["item", "get", "Google key", "--format", "json"], { env })).stdout) as { fields: { type: string; reference: string }[] };
  const r = await sync(["--group", eng.email, "--dry-run", "--key", doc.fields.find((f) => f.type === "file")!.reference, "--token", "opw://Personal/SCIM/credential"], { env: { ...env, OPENPASSWORD_GOOGLE_KEY: "", OPENPASSWORD_SCIM_TOKEN: "" } });
  assert.equal(r.dryRun, true);
});

await step("--watch logs ids only, and stops cleanly", async () => {
  google.users.push(gUser("gus"));
  eng.members = member("ann", "bob", "gus");
  const [cmd, ...pre] = CLI;
  const child = spawn(cmd, [...pre, "provisioning", "google", "sync", "--group", eng.email, "--watch", "1m"], { env: cli.env, stdio: ["ignore", "ignore", "pipe"] });
  let log = "";
  child.stderr.setEncoding("utf8").on("data", (d) => (log += d));
  const closed = new Promise((r) => child.on("close", r));
  for (let i = 0; !/"msg":"synced"/.test(log); i++) {
    if (i > 200 || child.exitCode !== null) assert.fail(log);
    await new Promise((r) => setTimeout(r, 100));
  }
  child.kill("SIGTERM");
  assert.equal(await closed, 0);
  const lines = log.trim().split("\n").map((l) => JSON.parse(l) as { msg: string; invited?: number });
  assert.equal(lines.find((l) => l.msg === "synced")!.invited, 1);
  assert.ok(!log.includes(domain), log);
  noSecrets({ stdout: "", stderr: log });
  assert.ok((await user("gus")).active);
});

console.log(`${passed} steps passed`);
google.stop();
