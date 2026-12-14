/**
 * Test fixture shared by the Python, Ansible and Pulumi end-to-end tests: on a running OpenPassword server it makes
 * an account, two vaults, a service account and some data, starts `opw connect serve` (from the CLI's sources),
 * runs a command with the address and tokens in its environment, and stops Connect again.
 *
 *   node --experimental-strip-types --no-warnings integrations/python/tests/with_connect.ts \
 *     --server http://127.0.0.1:3621 --data <server data dir> [--port 0] [--tmp <dir>] -- python3 -I …
 *
 * The command gets OPENPASSWORD_CONNECT_URL, OPENPASSWORD_CONNECT_TOKEN (read & write, vault "Automation" only),
 * OPW_TEST_READONLY_TOKEN, OPW_TEST_SEED (the seeded values, JSON) and OPW_TEST_CONNECT_LOG (Connect's request log).
 * Afterwards the log is checked for seeded values and tokens.
 */
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { ApiClient, createAccountMaterial, generateSecretKey, importPublicKey, newVaultRecord, randomBytes, toB64Url, utf8, wrapVaultKey } from "../../../packages/core/src/index.ts";
import { createClient } from "../../../packages/sdk/src/index.ts";

const here = path.dirname(fileURLToPath(import.meta.url));
const split = process.argv.indexOf("--");
if (split === -1) throw new Error("Put the command to run after --");
const options = process.argv.slice(2, split);
const command = process.argv.slice(split + 1);
const arg = (n: string) => {
  const i = options.indexOf(`--${n}`);
  return i === -1 ? undefined : options[i + 1];
};
const SERVER = arg("server") ?? "http://127.0.0.1:3621";
const DATA = arg("data");
if (!DATA) throw new Error("--data <server data dir> is required (sign-up emails are read from its outbox)");
const PORT = arg("port") ?? "0";
const tmpRoot = arg("tmp") ?? os.tmpdir();
fs.mkdirSync(tmpRoot, { recursive: true });
const tmp = fs.mkdtempSync(path.join(tmpRoot, "opw-connect-"));
const CLI = [path.join(here, "..", "..", "..", "apps", "cli", "src", "main.ts")];
const node = ["--experimental-strip-types", "--no-warnings"];

function emailCode(email: string): string {
  const outbox = path.join(DATA!, "outbox");
  for (const f of fs.readdirSync(outbox).sort().reverse()) {
    const lines = fs.readFileSync(path.join(outbox, f), "utf8").split(/\r?\n/);
    if (!lines.some((l) => l.trim().toLowerCase() === `to: ${email}`)) continue;
    const c = lines.find((l) => /^\d{6}$/.test(l.trim()));
    if (c) return c.trim();
  }
  throw new Error(`no email for ${email}`);
}

// ── account, vaults, service account ──
const run = `${Date.now().toString(36)}-${toB64Url(randomBytes(4)).toLowerCase().replace(/[^a-z0-9]/g, "")}`;
const email = `connect-${run}@example.com`;
const admin = new ApiClient({ baseUrl: SERVER });
const { verificationId } = await admin.signupEmail(email);
await new Promise((r) => setTimeout(r, 200));
const { emailToken } = await admin.signupEmailVerify(verificationId, emailCode(email));
const m = await createAccountMaterial(email, "connect e2e password 123", generateSecretKey());
const personal = await newVaultRecord({ name: "Personal", description: "", icon: "personal", color: "#4f7cff" }, "personal", m.keys.publicKey);
admin.token = (await admin.signup({ account: { name: `Connect ${run}`, type: "business" }, user: { name: "Admin", email }, salt: m.salt, iterations: m.iterations, verifier: m.verifier, keyset: m.keyset, vault: { id: personal.record.id, encAttrs: personal.record.encAttrs, encVaultKey: personal.record.encVaultKey }, deviceName: "connect e2e", emailToken })).token;
const svcEmail = `svc-connect-${run}@service.openpassword.local`;
const svcSecretKey = generateSecretKey();
const svcPassword = toB64Url(randomBytes(30));
const svc = await createAccountMaterial(svcEmail, svcPassword, svcSecretKey);
const sa = await admin.createServiceAccount({ name: "Connect", email: svcEmail, salt: svc.salt, iterations: svc.iterations, verifier: svc.verifier, keyset: svc.keyset });
for (const name of ["Automation", "Hidden"]) {
  const v = await newVaultRecord({ name, description: "", icon: "cloud", color: "#30a46c" }, "shared", m.keys.publicKey);
  await admin.createVault(v.record);
  await admin.grantVault(v.record.id, { userId: sa.id, permission: "edit", encVaultKey: await wrapVaultKey(v.key, await importPublicKey(svc.keyset.publicKey)) });
}
const SA_TOKEN = "opw_sa_" + toB64Url(utf8(JSON.stringify({ v: 1, url: SERVER, email: svcEmail, secretKey: svcSecretKey, password: svcPassword })));

// ── data ──
const seed = {
  password: `db-pass-%-${toB64Url(randomBytes(9))}`,
  apiKey: `sk_live_${toB64Url(randomBytes(12))}`,
  // must reach Ansible as text, never as a template
  template: "{{ 7 * 7 }} $HOME 'quoted' \"double\" ü",
  pem: "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkq\n-----END PRIVATE KEY-----\n",
  hidden: `hidden-${toB64Url(randomBytes(9))}`,
};
const sdk = await createClient({ token: SA_TOKEN });
await sdk.environments.create({ vault: "Automation", name: "Production", variables: { API_KEY: seed.apiKey, TEMPLATE: seed.template, REGION: { value: "eu-west-1", secret: false } } });
await sdk.environments.create({ vault: "Hidden", name: "Secret", variables: { NOPE: seed.hidden } });
await sdk.items.create({ vault: "Automation", category: "login", title: "db", tags: ["prod/db"], urls: ["db.example.com"], fields: [{ label: "username", value: "app" }, { label: "password", type: "concealed", value: seed.password }, { label: "one-time password", type: "otp", value: "JBSWY3DPEHPK3PXP" }] });
await sdk.items.create({ vault: "Automation", category: "server", title: "files", fields: [{ label: "pem", file: { name: "key.pem", data: utf8(seed.pem) } }] });
for (let i = 0; i < 2; i++) await sdk.items.create({ vault: "Automation", category: "password", title: "twin", fields: [{ label: "password", type: "concealed", value: `twin-${i}-${seed.hidden}` }] });
await sdk.items.create({ vault: "Hidden", category: "login", title: "other", fields: [{ label: "password", type: "concealed", value: seed.hidden }] });
await sdk.close();

// ── Connect ──
const env: NodeJS.ProcessEnv = { PATH: process.env.PATH, HOME: tmp, TMPDIR: tmp, OPENPASSWORD_CONFIG_DIR: path.join(tmp, "config"), OPENPASSWORD_KEYCHAIN: "0", OPENPASSWORD_SERVICE_ACCOUNT_TOKEN: SA_TOKEN, NO_COLOR: "1" };
function opw(args: string[]): Promise<string> {
  const child = spawn(process.execPath, [...node, ...CLI, ...args], { env, stdio: ["ignore", "pipe", "pipe"] });
  let stdout = "";
  let stderr = "";
  child.stdout.on("data", (c) => (stdout += c));
  child.stderr.on("data", (c) => (stderr += c));
  return new Promise((resolve, reject) => child.on("close", (code) => (code === 0 ? resolve(stdout) : reject(new Error(`opw ${args.join(" ")}: ${stderr}`)))));
}
const token = async (name: string, ...more: string[]) => (await opw(["connect", "token", "create", "--name", name, "--vault", "Automation", ...more])).trim().split("\n")[0];
const rw = await token("rw", "--write");
const ro = await token("ro");
assert.match(rw, /^opwc_/);

const server = spawn(process.execPath, [...node, ...CLI, "connect", "serve", "--port", PORT], { env, stdio: ["ignore", "pipe", "pipe"] });
let address = "";
let log = "";
server.stdout.setEncoding("utf8").on("data", (d) => (address += d));
server.stderr.setEncoding("utf8").on("data", (d) => (log += d));
const logFile = path.join(tmp, "connect.log");
server.stderr.pipe(fs.createWriteStream(logFile));
let code = 1;
try {
  for (let i = 0; !address.includes("\n"); i++) {
    if (i > 1200 || server.exitCode !== null) throw new Error(`Connect didn't start:\n${log}`);
    await new Promise((r) => setTimeout(r, 25));
  }
  console.log(`Connect on ${address.trim()} → ${command.join(" ")}`);
  const child = spawn(command[0], command.slice(1), {
    stdio: "inherit",
    env: { ...process.env, OPENPASSWORD_CONNECT_URL: address.trim(), OPENPASSWORD_CONNECT_TOKEN: rw, OPW_TEST_READONLY_TOKEN: ro, OPW_TEST_SEED: JSON.stringify(seed), OPW_TEST_CONNECT_LOG: logFile },
  });
  code = await new Promise<number>((resolve, reject) => child.on("error", reject).on("close", (c) => resolve(c ?? 1)));
  for (const s of [seed.password, seed.apiKey, seed.hidden, rw, ro, SA_TOKEN, svcPassword]) assert.ok(!log.includes(s), "Connect's log contains a secret");
  console.log(`Connect log: ${log.split("\n").filter((l) => / \/v1\//.test(l)).length} requests, no seeded values or tokens in it`);
} finally {
  server.kill("SIGINT");
  await new Promise((r) => (server.exitCode !== null ? r(null) : server.once("close", r)));
  fs.rmSync(tmp, { recursive: true, force: true });
}
process.exit(code);
