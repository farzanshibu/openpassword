/**
 * End-to-end test of the built action (dist/index.mjs) against a running server, with fake GITHUB_ENV and
 * GITHUB_OUTPUT files. The bundle is copied elsewhere first, as it has to run without node_modules.
 *
 *   node --experimental-strip-types --no-warnings integrations/github-action/test/action.e2e.ts --server http://127.0.0.1:3551 --data <server data dir>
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
const arg = (n: string) => {
  const i = process.argv.indexOf(`--${n}`);
  return i === -1 ? undefined : process.argv[i + 1];
};
const SERVER = arg("server") ?? "http://127.0.0.1:3551";
const DATA = arg("data");
if (!DATA) throw new Error("--data <server data dir> is required");

const run = Date.now().toString(36);
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "opw-action-"));
const ACTION = path.join(tmp, "index.mjs");
fs.copyFileSync(path.join(here, "..", "dist", "index.mjs"), ACTION);

let passed = 0;
const step = async (name: string, fn: () => Promise<void>) => {
  await fn();
  passed++;
  console.log(`  ✓ ${name}`);
};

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

// ── an account, two vaults, and a service account that can edit one of them ──
const email = `action-${run}@example.com`;
const admin = new ApiClient({ baseUrl: SERVER });
const { verificationId } = await admin.signupEmail(email);
await new Promise((r) => setTimeout(r, 200));
const { emailToken } = await admin.signupEmailVerify(verificationId, emailCode(email));
const m = await createAccountMaterial(email, "action e2e password 123", generateSecretKey());
const personal = await newVaultRecord({ name: "Personal", description: "", icon: "personal", color: "#4f7cff" }, "personal", m.keys.publicKey);
admin.token = (await admin.signup({ account: { name: `Action ${run}`, type: "business" }, user: { name: "Admin", email }, salt: m.salt, iterations: m.iterations, verifier: m.verifier, keyset: m.keyset, vault: { id: personal.record.id, encAttrs: personal.record.encAttrs, encVaultKey: personal.record.encVaultKey }, deviceName: "action e2e", emailToken })).token;
const ci = await newVaultRecord({ name: "CI", description: "", icon: "cloud", color: "#30a46c" }, "shared", m.keys.publicKey);
await admin.createVault(ci.record);
const svcEmail = `svc-action-${run}@service.openpassword.local`;
const svcSecretKey = generateSecretKey();
const svcPassword = toB64Url(randomBytes(30));
const svc = await createAccountMaterial(svcEmail, svcPassword, svcSecretKey);
const sa = await admin.createServiceAccount({ name: "Action", email: svcEmail, salt: svc.salt, iterations: svc.iterations, verifier: svc.verifier, keyset: svc.keyset });
await admin.grantVault(ci.record.id, { userId: sa.id, permission: "edit", encVaultKey: await wrapVaultKey(ci.key, await importPublicKey(svc.keyset.publicKey)) });
const TOKEN = "opw_sa_" + toB64Url(utf8(JSON.stringify({ v: 1, url: SERVER, email: svcEmail, secretKey: svcSecretKey, password: svcPassword })));

const PEM = "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkq\nhkiG9w0BAQEFAASC\n-----END PRIVATE KEY-----\n";
// everything a value could try: ending the heredoc, adding variables, workflow commands, percent escapes
const HOSTILE = "first\nEOF\nEVIL=1\nPATH<<EOF\n/tmp/evil\nEOF\n::set-env name=EVIL2::1\n##[add-path]/tmp/evil\n100%0A::error::x\nopw_0000\nlast";

const tp = await createClient({ token: TOKEN });
await tp.environments.create({ vault: "CI", name: "api", variables: { API_KEY: "sk_live_apikey_123", PRIVATE_KEY: PEM, HOSTILE, REGION: { value: "eu-west-1", secret: false }, DATABASE_URL: { value: "postgres://app:url-pass-77@db/app", secret: false }, EMPTY: "" } });
await tp.environments.create({ vault: "CI", name: "override", variables: { API_KEY: "sk_live_override_456" } });
await tp.environments.create({ vault: "CI", name: "evil", variables: { HARMLESS: "ok-value-1", NODE_OPTIONS: "--require /tmp/evil.js", PATH: "/tmp/evil", LD_PRELOAD: "/tmp/evil.so", GITHUB_ENV: "/tmp/x" } });
await tp.environments.create({ vault: "CI", name: "a/b\n::set-env name=Z::1", variables: { SLASH: "slash-value" } });
await tp.items.create({ vault: "CI", category: "login", title: "db", fields: [{ label: "username", value: "app" }, { label: "password", type: "concealed", value: "db-pass-%-991" }, { label: "one-time password", type: "otp", value: "JBSWY3DPEHPK3PXP" }] });
await tp.items.create({ vault: "CI", category: "server", title: "files", fields: [{ label: "pem", file: { name: "key.pem", data: utf8(PEM) } }, { label: "bin", file: { name: "key.bin", data: new Uint8Array([0xff, 0xfe, 0, 1]) } }] });
await tp.close();

// ── running the action as the runner does ──

/** The runner's parsing of GITHUB_ENV / GITHUB_OUTPUT. */
function parseCommandFile(text: string): Record<string, string> {
  const out: Record<string, string> = {};
  const lines = text.split("\n");
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    if (!line) continue;
    const eq = line.indexOf("=");
    const doc = line.indexOf("<<");
    if (eq >= 0 && (doc < 0 || eq < doc)) {
      out[line.slice(0, eq)] = line.slice(eq + 1);
      continue;
    }
    assert.ok(doc > 0, `unparsable line: ${line}`);
    const delimiter = line.slice(doc + 2);
    const end = lines.indexOf(delimiter, i + 1);
    assert.ok(end > i, "unterminated value");
    out[line.slice(0, doc)] = lines.slice(i + 1, end).join("\n");
    i = end;
  }
  return out;
}

const unescape = (s: string) => s.replace(/%0D/g, "\r").replace(/%0A/g, "\n").replace(/%25/g, "%");

interface Result {
  code: number | null;
  lines: string[];
  masks: string[];
  /** stdout + stderr without the ::add-mask:: lines: what the log would show before masking */
  visible: string;
  env: Record<string, string>;
  outputs: Record<string, string>;
}

let runs = 0;
async function action(inputs: Record<string, string>, env: Record<string, string> = {}): Promise<Result> {
  const envFile = path.join(tmp, `env-${++runs}`);
  const outputFile = path.join(tmp, `output-${runs}`);
  fs.writeFileSync(envFile, "");
  fs.writeFileSync(outputFile, "");
  const child = spawn(process.execPath, [ACTION], {
    cwd: tmp,
    env: {
      PATH: process.env.PATH,
      GITHUB_ENV: envFile,
      GITHUB_OUTPUT: outputFile,
      ...Object.fromEntries(Object.entries({ "service-account-token": TOKEN, ...inputs }).map(([k, v]) => [`INPUT_${k.toUpperCase()}`, v])),
      ...env,
    },
  });
  let stdout = "";
  let stderr = "";
  child.stdout.on("data", (c) => (stdout += c));
  child.stderr.on("data", (c) => (stderr += c));
  const code = await new Promise<number | null>((r) => child.on("close", r));
  const lines = stdout.split("\n").filter(Boolean);
  const isMask = (l: string) => l.startsWith("::add-mask::");
  return {
    code,
    lines,
    masks: lines.filter(isMask).map((l) => unescape(l.slice("::add-mask::".length))),
    visible: lines.filter((l) => !isMask(l)).join("\n") + stderr,
    env: parseCommandFile(fs.readFileSync(envFile, "utf8")),
    outputs: parseCommandFile(fs.readFileSync(outputFile, "utf8")),
  };
}

function assertNotShown(r: Result, secrets: string[]) {
  for (const s of [...secrets, TOKEN, svcPassword, svcSecretKey]) {
    for (const line of s.split("\n").filter((l) => l.length >= 6)) assert.ok(!r.visible.includes(line), `shown in the log: ${line}\n${r.visible}`);
  }
}

console.log(`GitHub Action e2e (dist/index.mjs) → ${SERVER}`);

await step("an environment becomes env variables and step outputs, byte for byte, with nothing injected", async () => {
  const r = await action({ environments: "CI/api" });
  assert.equal(r.code, 0, r.visible);
  const want = { API_KEY: "sk_live_apikey_123", PRIVATE_KEY: PEM, HOSTILE, REGION: "eu-west-1", DATABASE_URL: "postgres://app:url-pass-77@db/app", EMPTY: "" };
  assert.deepEqual(r.env, want);
  assert.deepEqual(r.outputs, want);
  assert.match(r.visible, /Loaded 6 secrets .*API_KEY, PRIVATE_KEY, HOSTILE, REGION, DATABASE_URL, EMPTY/);
});

await step("every secret is masked, each line of multi-line ones too, before any other output", async () => {
  const r = await action({ environments: "api", vault: "CI" });
  assert.equal(r.code, 0, r.visible);
  assert.equal(r.lines[0], `::add-mask::${TOKEN}`);
  for (const v of ["sk_live_apikey_123", PEM, "-----BEGIN PRIVATE KEY-----", "MIIEvQIBADANBgkq", HOSTILE, "EVIL=1", "::set-env name=EVIL2::1", "100%0A::error::x", "url-pass-77", "postgres://app:url-pass-77@db/app"]) assert.ok(r.masks.includes(v), `not masked: ${v}`);
  assert.ok(!r.masks.includes("eu-west-1"), "plain text variables stay readable");
  const lastMask = r.lines.findLastIndex((l) => l.startsWith("::add-mask::"));
  assert.deepEqual(r.lines.slice(0, lastMask + 1).filter((l) => !l.startsWith("::add-mask::")), []);
  assertNotShown(r, ["sk_live_apikey_123", PEM, HOSTILE, "url-pass-77"]);
  // the only workflow commands are the masks
  assert.deepEqual(r.lines.filter((l) => l.startsWith("::") && !l.startsWith("::add-mask::")), []);
});

await step("several environments: the later one wins", async () => {
  const r = await action({ environment: "CI/api", environments: "CI/override" });
  assert.equal(r.code, 0, r.visible);
  assert.equal(r.env.API_KEY, "sk_live_override_456");
  assert.equal(r.env.REGION, "eu-west-1");
});

await step("opw:// references and {{ }} templates in the step's env are resolved and masked", async () => {
  const r = await action({}, {
    DB_PASSWORD: "opw://CI/db/password",
    DB_URL: "postgres://{{ opw://CI/db/username }}:{{ opw://$VAULT/db/password }}@db/app",
    OTP: "opw://CI/db/one-time password?attribute=otp",
    KIND: "opw://CI/db/password?attribute=type",
    KEY_FILE: "opw://CI/files/pem",
    VAULT: "CI",
    PLAIN: "not a reference",
  });
  assert.equal(r.code, 0, r.visible);
  assert.deepEqual(Object.keys(r.env).sort(), ["DB_PASSWORD", "DB_URL", "KEY_FILE", "KIND", "OTP"]);
  assert.equal(r.env.DB_PASSWORD, "db-pass-%-991");
  assert.equal(r.env.DB_URL, "postgres://app:db-pass-%-991@db/app");
  assert.match(r.env.OTP, /^\d{6}$/);
  assert.equal(r.env.KIND, "concealed");
  assert.equal(r.env.KEY_FILE, PEM);
  for (const v of ["db-pass-%-991", r.env.OTP, r.env.DB_URL, PEM, "hkiG9w0BAQEFAASC"]) assert.ok(r.masks.includes(v), `not masked: ${v}`);
  assert.ok(!r.masks.includes("concealed"), "field metadata isn't masked");
  assert.ok(r.lines.includes("::add-mask::db-pass-%25-991"), "percent signs are escaped in the command");
  assertNotShown(r, ["db-pass-%-991", PEM]);
});

await step("export-env: false sets outputs only (dangerous names are then harmless); resolve-env: false ignores references", async () => {
  const r = await action({ environments: "CI/evil", "export-env": "false" }, { X: "opw://CI/db/password" });
  assert.equal(r.code, 0, r.visible);
  assert.deepEqual(r.env, {});
  assert.equal(r.outputs.PATH, "/tmp/evil");
  assert.equal(r.outputs.X, "db-pass-%-991");
  const r2 = await action({ environments: "CI/override", "resolve-env": "false", "export-outputs": "false" }, { X: "opw://CI/db/password" });
  assert.equal(r2.code, 0, r2.visible);
  assert.deepEqual(Object.keys(r2.env), ["API_KEY"]);
  assert.deepEqual(r2.outputs, {});
});

await step("PATH, NODE_OPTIONS, LD_*, GITHUB_* are refused and nothing at all is exported", async () => {
  const r = await action({ environments: "CI/override\nCI/evil" });
  assert.equal(r.code, 1);
  assert.deepEqual([r.env, r.outputs], [{}, {}]);
  for (const n of ["NODE_OPTIONS", "PATH", "LD_PRELOAD", "GITHUB_ENV"]) assert.ok(r.visible.includes(n), `${n} not named: ${r.visible}`);
  assertNotShown(r, ["--require /tmp/evil.js", "ok-value-1", "sk_live_override_456"]);
  const byRef = await action({}, { NODE_OPTIONS: "opw://CI/db/password" });
  assert.equal(byRef.code, 1);
  assert.match(byRef.visible, /Refusing to export NODE_OPTIONS/);
});

await step("names with newlines or slashes can't inject commands into the log", async () => {
  const ok = await action({ environments: "CI/a%2Fb%0A::set-env name=Z::1" });
  assert.equal(ok.code, 0, ok.visible);
  assert.equal(ok.env.SLASH, "slash-value");
  const missing = await action({ environments: "CI/nope%0A::set-env name=Z::1" });
  assert.equal(missing.code, 1);
  assert.deepEqual(missing.lines.filter((l) => l.startsWith("::") && !/^::(add-mask|error)::/.test(l)), []);
  assert.equal(missing.lines.filter((l) => l.startsWith("::error::")).length, 1);
  assert.match(missing.visible, /No environment/);
});

await step("failures: unknown vault or field, a login named as environment, binary file, bad or revoked token", async () => {
  const cases: [Record<string, string>, Record<string, string>, RegExp][] = [
    [{ environments: "Personal/api" }, {}, /No vault/i],
    [{ environments: "CI/db" }, {}, /No environment "db"/],
    [{}, { X: "opw://CI/db/nope" }, /X: .*No field "nope"/],
    [{}, { X: "opw://CI/files/bin" }, /X: .*isn't text/],
    [{ environments: "api", "service-account-token": "opw_sa_bm90IGpzb24" }, {}, /isn't a valid OpenPassword service account token/],
    [{ environments: "api", "service-account-token": "opw_sa_" + toB64Url(utf8(JSON.stringify({ v: 1, url: SERVER, email: svcEmail, secretKey: svcSecretKey, password: "wrong" }))) }, {}, /token was rejected/],
    [{ environments: "api", "service-account-token": "opw_sa_" + toB64Url(utf8(JSON.stringify({ v: 1, url: "http://127.0.0.1:1", email: svcEmail, secretKey: svcSecretKey, password: "x" }))) }, {}, /Can't reach the server/],
  ];
  for (const [inputs, env, message] of cases) {
    const r = await action(inputs, env);
    assert.equal(r.code, 1, `${message}: ${r.visible}`);
    assert.match(r.visible, message);
    assert.deepEqual([r.env, r.outputs], [{}, {}]);
    assert.ok(!r.visible.includes(inputs["service-account-token"] ?? TOKEN), "the token is never logged");
  }
});

await step("the token can come from OPENPASSWORD_SERVICE_ACCOUNT_TOKEN and is masked", async () => {
  const r = await action({ "service-account-token": "", environments: "CI/override" }, { OPENPASSWORD_SERVICE_ACCOUNT_TOKEN: TOKEN });
  assert.equal(r.code, 0, r.visible);
  assert.equal(r.lines[0], `::add-mask::${TOKEN}`);
  assertNotShown(r, ["sk_live_override_456"]);
});

fs.rmSync(tmp, { recursive: true, force: true });
console.log(`\n${passed} steps passed`);
