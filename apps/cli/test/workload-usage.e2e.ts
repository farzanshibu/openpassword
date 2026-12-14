/**
 * Workload identity for opw connect (a mock OIDC issuer) and item usage reports from opw and the SDK, against a
 * running server.
 *
 *   node --experimental-strip-types --no-warnings test/workload-usage.e2e.ts --server http://127.0.0.1:3410 \
 *     --data <server data dir> [--cli "node dist/opw.mjs"]
 */
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import type { AddressInfo } from "node:net";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  KeyRing,
  applySync,
  createAccountMaterial,
  encryptItem,
  generateSecretKey,
  importPublicKey,
  newItem,
  newVaultRecord,
  setEnvironmentVariables,
  toB64Url,
  utf8,
  wrapVaultKey,
  type ItemUsageEvent,
} from "../../../packages/core/src/index.ts";
import { createClient } from "../../../packages/sdk/src/index.ts";
import { Proxy, createAccount, mkTemp, ok, runCli, type Runner } from "./e2e-lib.ts";
import { startIssuer } from "./oidc-mock.ts";

const here = path.dirname(fileURLToPath(import.meta.url));
const arg = (name: string, def?: string) => {
  const i = process.argv.indexOf(`--${name}`);
  return i !== -1 ? process.argv[i + 1] : def;
};
const SERVER = arg("server", process.env.E2E_SERVER ?? "http://127.0.0.1:3410")!;
const DATA = arg("data", process.env.E2E_DATA);
if (!DATA) throw new Error("--data <server data dir> is required (sign-up emails are read from its outbox)");
const CLI = (arg("cli", process.env.E2E_CLI) ?? `node --experimental-strip-types --no-warnings ${path.join(here, "..", "src", "main.ts")}`).split(" ");

const run = Date.now().toString(36);
const work = mkTemp(arg("tmp", os.tmpdir())!, "opw-workload-e2e");
let passed = 0;
async function step(name: string, fn: () => Promise<void>) {
  await fn();
  passed++;
  console.log(`  ✓ ${name}`);
}

// ───────────────────────────── a proxy that watches the usage reports ─────────────────────────────

/** what the clients sent to /api/items/usage */
const reports: string[] = [];
let usageMode: "forward" | "hang" | "fail" = "forward";
const target = new URL(SERVER);
const proxy = http.createServer((req, res) => {
  const chunks: Buffer[] = [];
  req.on("data", (c) => chunks.push(c));
  req.on("end", () => {
    const body = Buffer.concat(chunks);
    if (req.url === "/api/items/usage") {
      reports.push(body.toString("utf8"));
      if (usageMode === "hang") return;
      if (usageMode === "fail") return void res.writeHead(500).end("{}");
    }
    const up = http.request({ host: target.hostname, port: target.port, method: req.method, path: req.url, headers: req.headers }, (r) => {
      res.writeHead(r.statusCode ?? 502, r.headers);
      r.pipe(res);
    });
    up.on("error", () => res.destroy());
    up.end(body);
  });
});
await new Promise<void>((r) => proxy.listen(0, "127.0.0.1", () => r()));
const URL_ = `http://127.0.0.1:${(proxy.address() as AddressInfo).port}`;
const issuer = await startIssuer();
console.log(`workload identity and item usage e2e → ${SERVER} (work dir ${work})`);

const env = (name: string, extra: NodeJS.ProcessEnv = {}): NodeJS.ProcessEnv => ({
  PATH: process.env.PATH,
  HOME: work,
  OPENPASSWORD_CONFIG_DIR: path.join(work, name),
  OPENPASSWORD_KEYCHAIN: "0",
  OPENPASSWORD_TEST_OIDC_ALLOW_HTTP: "1",
  NO_COLOR: "1",
  TMPDIR: work,
  ...extra,
});

// ───────────────────────────── accounts and data ─────────────────────────────

const PASSWORD = "correct horse battery staple 42";
const alice = await createAccount(SERVER, DATA, `workload-alice-${run}@example.com`, PASSWORD);
const eng = await newVaultRecord({ name: "Eng", description: "", icon: "code", color: "#8e4ec6" }, "shared", alice.keys.publicKey);
const ops = await newVaultRecord({ name: "Ops", description: "", icon: "cloud", color: "#30a46c" }, "shared", alice.keys.publicKey);
await alice.api.createVault(eng.record);
await alice.api.createVault(ops.record);

async function put(vault: typeof eng, item: ReturnType<typeof newItem>) {
  await alice.api.putItem(item.id, { vaultId: vault.record.id, ...(await encryptItem(vault.key, item)), baseVersion: 0 });
  return item;
}
const login_ = newItem("LOGIN", eng.record.id);
login_.title = "Zebra Database";
login_.sections[0].fields.find((f) => f.purpose === "USERNAME")!.value = "admin-zebra";
login_.sections[0].fields.find((f) => f.purpose === "PASSWORD")!.value = "zebra-secret-password";
await put(eng, login_);
const otherItem = newItem("LOGIN", ops.record.id);
otherItem.title = "Ops login";
otherItem.sections[0].fields.find((f) => f.purpose === "PASSWORD")!.value = "ops-secret";
await put(ops, otherItem);
const envItem = newItem("ENVIRONMENT", eng.record.id);
envItem.title = "Staging";
await put(eng, setEnvironmentVariables(envItem, [{ name: "API_KEY", value: "quokka-value" }]));

// a service account with both vaults
const saEmail = `svc-${run}@service.openpassword.local`;
const creds = { secretKey: generateSecretKey(), password: `service password ${run} long enough` };
const m = await createAccountMaterial(saEmail, creds.password, creds.secretKey);
const sa = await alice.api.createServiceAccount({ name: "CI reader", email: saEmail, salt: m.salt, iterations: m.iterations, verifier: m.verifier, keyset: m.keyset });
const ring = new KeyRing(alice.keys);
await applySync(ring, await alice.api.sync(), {}, true);
for (const v of [eng, ops]) await alice.api.grantVault(v.record.id, { userId: sa.id, permission: "edit", encVaultKey: await wrapVaultKey(ring.vaultKeys.get(v.record.id)!, await importPublicKey(m.keyset.publicKey)) });
const saToken = "opw_sa_" + toB64Url(utf8(JSON.stringify({ v: 1, url: URL_, email: saEmail, ...creds })));
const svc: Runner = { command: CLI, env: env("svc", { OPENPASSWORD_SERVICE_ACCOUNT_TOKEN: saToken }) };

const events = (await alice.api.createEventToken({ name: "usage", scopes: ["itemusages"], expiresInDays: 1 })).token;
let cursor = "";
/** item-usage events recorded since the last call */
async function newEvents(): Promise<ItemUsageEvent[]> {
  const r = await fetch(`${SERVER}/api/events/itemusages?limit=1000${cursor ? `&cursor=${cursor}` : ""}`, { headers: { authorization: `Bearer ${events}` } });
  assert.equal(r.status, 200);
  const page = (await r.json()) as { items: ItemUsageEvent[]; cursor: string };
  cursor = page.cursor;
  return page.items;
}
const brief = (l: ItemUsageEvent[]) => l.map((e) => `${e.action}:${e.field ?? "-"}:${e.item_uuid}`).sort();
const of = (action: string, field: string | null, item: { id: string }) => `${action}:${field ?? "-"}:${item.id}`;

// ───────────────────────────── item usage ─────────────────────────────

await step("opw read, item get, run and environments are reported with ids only", async () => {
  assert.equal((await ok(svc, ["read", "opw://Eng/Zebra Database/password"])).stdout, "zebra-secret-password\n");
  assert.deepEqual(brief(await newEvents()), [of("reveal", "password", login_)]);
  await ok(svc, ["item", "get", "Zebra Database"]);
  await ok(svc, ["item", "get", "Zebra Database", "--reveal"]);
  await ok(svc, ["item", "get", "Zebra Database", "--fields", "username"]);
  assert.deepEqual(brief(await newEvents()), [of("open", null, login_), of("open", null, login_), of("reveal", null, login_)].sort());
  const r = await ok(svc, ["run", "--environment", "Staging", "--no-masking", "--", process.execPath, "-e", "process.stdout.write(process.env.API_KEY + process.env.U)"], { env: { U: "opw://Eng/Zebra Database/username" } });
  assert.equal(r.stdout, "quokka-valueadmin-zebra");
  const list = await newEvents();
  assert.deepEqual(brief(list), [of("fill", "other", envItem), of("fill", "username", login_)].sort());
  assert.equal(list[0].user.name, "CI reader");
  assert.equal(list[0].user.email, saEmail);
  assert.match(list[0].client.app_name ?? "", /OpenPassword CLI \(service account\)/);
});

await step("the SDK reports too, and close() sends what's waiting", async () => {
  const c = await createClient({ token: saToken });
  await c.secrets.resolveAll({ A: "opw://Eng/Zebra Database/password", B: "opw://Eng/Zebra Database/password" });
  await c.items.get("Ops login");
  await c.environments.values("Staging");
  await c.items.list();
  await c.close();
  assert.deepEqual(brief(await newEvents()), [of("fill", "other", envItem), of("fill", "password", login_), of("reveal", null, otherItem)].sort());
});

await step("no names or values are ever sent", async () => {
  assert.ok(reports.length >= 4);
  for (const body of reports) {
    for (const bad of ["Zebra", "zebra", "quokka", "Staging", "API_KEY", "ops-secret", "Ops login"]) assert.ok(!body.includes(bad), `"${bad}" in ${body}`);
    for (const e of (JSON.parse(body) as { events: object[] }).events) assert.deepEqual(Object.keys(e).filter((k) => !["itemId", "vaultId", "action", "field", "at"].includes(k)), []);
  }
});

await step("a report that hangs or fails neither fails nor noticeably delays the command", async () => {
  const time = async () => {
    const t = Date.now();
    assert.equal((await ok(svc, ["read", "-n", "opw://Eng/Zebra Database/username"])).stdout, "admin-zebra");
    return Date.now() - t;
  };
  const normal = await time();
  usageMode = "hang";
  const hung = await time();
  usageMode = "fail";
  await time();
  usageMode = "forward";
  assert.ok(hung < normal + 1800, `took ${hung} ms with a hanging report, ${normal} ms normally`);
  console.log(`    (read: ${normal} ms, with the report hanging: ${hung} ms)`);
  await newEvents();
});

await step("nothing when offline, and nothing when the policy is off", async () => {
  const gate = new Proxy(SERVER);
  await gate.start();
  const me: Runner = { command: CLI, env: env("user") };
  const out = await ok(me, ["signin"], { input: [gate.url, alice.email, alice.secretKey, alice.password].join("\n") + "\n" });
  const [, name, value] = /^export (OPENPASSWORD_SESSION_[A-Za-z0-9_]+)="([^"]+)"$/m.exec(out.stdout)!;
  me.env[name] = value;
  await ok(me, ["read", "opw://Eng/Zebra Database/password"]);
  assert.deepEqual(brief(await newEvents()), [of("reveal", "password", login_)], "a person's reads are reported too");
  await gate.stop();
  const before = reports.length;
  assert.equal((await ok(me, ["read", "opw://Eng/Zebra Database/password"])).stdout, "zebra-secret-password\n");
  await gate.start();
  assert.equal(reports.length, before);
  assert.deepEqual(await newEvents(), [], "offline reads aren't queued for later");

  await alice.api.updatePolicies({ itemUsageReporting: false });
  await ok(svc, ["read", "opw://Eng/Zebra Database/password"]);
  assert.deepEqual(await newEvents(), []);
  await alice.api.updatePolicies({ itemUsageReporting: true });
  await gate.stop();
});

// ───────────────────────────── workload identity ─────────────────────────────

const connect = { ...svc, env: env("connect", { OPENPASSWORD_SERVICE_ACCOUNT_TOKEN: saToken }) };
const rule = (...extra: string[]) => ["connect", "trust", "add", "--issuer", issuer.url, "--audience", "https://connect.test", ...extra];

await step("trust rules are checked when added", async () => {
  const refuse = async (args: string[], match: RegExp) => {
    const r = await runCli(connect, args);
    assert.equal(r.code, 2, r.stderr);
    assert.match(r.stderr, match);
  };
  await refuse(["connect", "trust", "add", "--name", "x", "--issuer", "http://issuer.example.com", "--audience", "a", "--subject", "s", "--vault", "Eng"], /https/);
  await refuse(rule("--name", "x", "--vault", "Eng"), /--subject/);
  await refuse(rule("--name", "x", "--subject", "*", "--vault", "Eng"), /matches too much/);
  await refuse(rule("--name", "x", "--subject", "repo:*", "--vault", "Eng"), /matches too much/);
  await refuse(rule("--name", "x", "--subject", "repo:acme/*"), /--vault/);
  await refuse(["connect", "trust", "add", "--name", "x", "--issuer", issuer.url, "--subject", "repo:acme/*", "--vault", "Eng"], /audience/);
  await refuse(["connect", "trust", "add", "--name", "x", "--issuer", "https://token.actions.githubusercontent.com", "--audience", "a", "--claim", "ref=refs/heads/main", "--vault", "Eng"], /name the owner/);
  const without = { ...connect, env: { ...connect.env, OPENPASSWORD_TEST_OIDC_ALLOW_HTTP: "" } };
  const r = await runCli(without, rule("--name", "x", "--subject", "repo:acme/*", "--vault", "Eng"));
  assert.equal(r.code, 2, "a mock http issuer needs the test override");
  await ok(connect, rule("--name", "deploy", "--subject", "repo:acme/app:ref:refs/heads/main", "--claim", "environment=production", "--vault", "Eng"));
  await ok(connect, rule("--name", "writer", "--subject", "repo:acme/writer:*", "--vault", "Ops", "--write"));
  assert.match((await ok(connect, ["connect", "trust", "list"])).stdout, /deploy[\s\S]*writer/);
});

await step("opw connect serve accepts ID tokens within a rule's limits", async () => {
  const stored = (await ok(connect, ["connect", "token", "create", "--name", "static", "--vault", "Eng"])).stdout.trim();
  const child = spawn(CLI[0], [...CLI.slice(1), "connect", "serve", "--port", "0", "--cache-ttl", "0s"], { env: connect.env, stdio: ["ignore", "pipe", "pipe"] });
  let log = "";
  child.stderr.setEncoding("utf8").on("data", (d) => (log += d));
  const sent: string[] = [];
  try {
    const base = await new Promise<string>((resolve, reject) => {
      child.stdout.setEncoding("utf8").once("data", (d: string) => resolve(d.trim()));
      child.once("close", (c) => reject(new Error(`connect serve exited ${c}: ${log}`)));
    });
    const req = async (p: string, token: string, init: RequestInit = {}) => {
      sent.push(token);
      const r = await fetch(base + p, { ...init, headers: { authorization: `Bearer ${token}`, "content-type": "application/json" } });
      return { status: r.status, body: (r.status === 204 ? null : await r.json()) as Record<string, unknown> & { error?: { code: string; message: string } } };
    };
    const secret = "/v1/secrets?ref=" + encodeURIComponent("opw://Eng/Zebra Database/password");
    const good = await issuer.token({ environment: "production" });
    const r = await req(secret, good);
    assert.deepEqual([r.status, r.body.value], [200, "zebra-secret-password"]);
    assert.deepEqual(((await req("/v1/vaults", good)).body as unknown as { name: string }[]).map((v) => v.name), ["Eng"]);
    assert.equal((await req("/v1/secrets?ref=" + encodeURIComponent("opw://Ops/Ops login/password"), good)).status, 403);
    assert.equal((await req(`/v1/items/${login_.id}`, good, { method: "DELETE" })).status, 403, "read-only");

    const now = Math.floor(Date.now() / 1000);
    for (const [why, token] of [
      ["another branch", await issuer.token({ environment: "production", sub: "repo:acme/app:ref:refs/heads/evil" })],
      ["no environment claim", await issuer.token()],
      ["another audience", await issuer.token({ environment: "production", aud: "https://elsewhere" })],
      ["expired", await issuer.token({ environment: "production", iat: now - 600, exp: now - 300 })],
      ["another issuer", await issuer.token({ environment: "production", iss: "https://evil.example" })],
      ["unsigned", `${Buffer.from('{"alg":"none"}').toString("base64url")}.${good.split(".")[1]}.`],
    ] as const) {
      const res = await req(secret, token);
      assert.equal(res.status, 401, `${why}: ${JSON.stringify(res.body)}`);
      assert.ok(!res.body.value);
    }

    // the second rule: its own vault, writing allowed
    const writer = await issuer.token({ sub: "repo:acme/writer:pull_request" });
    assert.equal((await req("/v1/items", writer, { method: "POST", body: JSON.stringify({ vault: "Ops", title: "From a workload", category: "secure-note" }) })).status, 201);
    assert.equal((await req("/v1/items", writer, { method: "POST", body: JSON.stringify({ vault: "Eng", title: "nope" }) })).status, 403);

    // access tokens work as before
    assert.equal((await req(secret, stored)).status, 200);
    assert.equal((await req(secret, "opwc_" + "x".repeat(43))).status, 401);

    await ok(connect, ["connect", "trust", "remove", "deploy"]);
    assert.equal((await req(secret, await issuer.token({ environment: "production" }))).status, 401, "removing a rule takes effect at once");

    await new Promise((done) => setTimeout(done, 1500));
    const used = await newEvents();
    assert.ok(used.some((e) => e.action === "fill" && e.field === "password" && e.item_uuid === login_.id && e.user.name === "CI reader"), "connect reads are reported");
  } finally {
    child.kill("SIGTERM");
    await new Promise((r) => child.once("close", r));
  }
  assert.match(log, /rule="deploy" sub="repo:acme\/app:ref:refs\/heads\/main"/);
  for (const t of sent) assert.ok(!log.includes(t), "tokens are never logged");
  assert.ok(!log.includes("zebra-secret-password"));
});

await issuer.close();
proxy.closeAllConnections();
proxy.close();
fs.rmSync(work, { recursive: true, force: true });
console.log(`\n${passed} steps passed`);
process.exit(0);
