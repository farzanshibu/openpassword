/**
 * End-to-end test of the SDK against a running server.
 *
 *   node --experimental-strip-types --no-warnings test/sdk.e2e.ts --server http://127.0.0.1:3410 --data <server data dir> [--dist] [--cli apps/cli/dist/opw.mjs]
 *
 * --dist tests the built bundle (dist/index.js) instead of the sources. --cli (the CLI's node bundle) adds the
 * "reuse an opw signin session" check.
 */
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  ApiClient,
  KeyRing,
  applySync,
  createAccountMaterial,
  generateSecretKey,
  importPublicKey,
  newVaultRecord,
  parseOtp,
  randomBytes,
  toB64Url,
  totp,
  utf8,
  wrapVaultKey,
} from "../../core/src/index.ts";

const here = path.dirname(fileURLToPath(import.meta.url));
const arg = (n: string) => {
  const i = process.argv.indexOf(`--${n}`);
  return i === -1 ? undefined : process.argv[i + 1];
};
const SERVER = arg("server") ?? "http://127.0.0.1:3410";
const DATA = arg("data");
if (!DATA) throw new Error("--data <server data dir> is required");
const CLI = arg("cli");
const sdk = (process.argv.includes("--dist") ? await import(path.join(here, "..", "dist", "index.js")) : await import("../src/index.ts")) as typeof import("../src/index.ts");
const { createClient, OpenPasswordError } = sdk;
const run = Date.now().toString(36);
let passed = 0;
const step = async (name: string, fn: () => Promise<void>) => {
  await fn();
  passed++;
  console.log(`  ✓ ${name}`);
};
const code = (c: string) => (e: unknown) => e instanceof OpenPasswordError && e.code === c;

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

async function signup(email: string, password: string) {
  const api = new ApiClient({ baseUrl: SERVER });
  const { verificationId } = await api.signupEmail(email);
  await new Promise((r) => setTimeout(r, 200));
  const { emailToken } = await api.signupEmailVerify(verificationId, emailCode(email));
  const secretKey = generateSecretKey();
  const m = await createAccountMaterial(email, password, secretKey);
  const v = await newVaultRecord({ name: "Personal", description: "", icon: "personal", color: "#4f7cff" }, "personal", m.keys.publicKey);
  const s = await api.signup({ account: { name: `SDK ${run}`, type: "business" }, user: { name: "SDK Admin", email }, salt: m.salt, iterations: m.iterations, verifier: m.verifier, keyset: m.keyset, vault: { id: v.record.id, encAttrs: v.record.encAttrs, encVaultKey: v.record.encVaultKey }, deviceName: "sdk e2e", emailToken });
  api.token = s.token;
  await api.updatePolicies({ autoLockMinutes: 1440 });
  return { api, email, password, secretKey, keys: m.keys };
}

console.log(`@openpassword/sdk e2e (${process.argv.includes("--dist") ? "dist/index.js" : "src"}) → ${SERVER}`);
const admin = await signup(`sdk-admin-${run}@example.com`, "sdk admin password 123");
// a shared vault, and a service account that can edit it (as the admin console does)
const prod = await newVaultRecord({ name: "Prod", description: "", icon: "cloud", color: "#30a46c" }, "shared", admin.keys.publicKey);
await admin.api.createVault(prod.record);
const svcEmail = `svc-sdk-${run}@service.openpassword.local`;
const svcSecretKey = generateSecretKey();
const svcPassword = toB64Url(randomBytes(30));
const svcM = await createAccountMaterial(svcEmail, svcPassword, svcSecretKey);
const sa = await admin.api.createServiceAccount({ name: "SDK", email: svcEmail, salt: svcM.salt, iterations: svcM.iterations, verifier: svcM.verifier, keyset: svcM.keyset });
await admin.api.grantVault(prod.record.id, { userId: sa.id, permission: "edit", encVaultKey: await wrapVaultKey(prod.key, await importPublicKey(svcM.keyset.publicKey)) });
const TOKEN = "opw_sa_" + toB64Url(utf8(JSON.stringify({ v: 1, url: SERVER, email: svcEmail, secretKey: svcSecretKey, password: svcPassword })));

const tp = await createClient({ token: TOKEN, deviceName: "sdk e2e" });

await step("service account token: signs in, sees only its vaults", async () => {
  assert.equal(tp.kind, "service");
  assert.equal(tp.user.email, svcEmail);
  assert.deepEqual((await tp.vaults.list()).map((v) => v.name), ["Prod"]);
  assert.equal((await tp.vaults.get("prod")).permission, "edit");
  await assert.rejects(tp.vaults.get("Personal"), code("not_found"));
});

let dbId = "";
await step("items.create: fields, sections, tags, URLs; the server holds ciphertext the admin can read", async () => {
  const db = await tp.items.create({
    vault: "Prod",
    category: "database",
    title: "Main DB",
    fields: [
      { label: "server", value: "db.internal" },
      { label: "password", type: "concealed", value: "s3cret" },
      { section: "Extra", label: "port", value: "5432" },
      { section: "Extra", label: "expires", type: "monthYear", value: "04/2030" },
    ],
    tags: ["db"],
    urls: ["db.internal:5432"],
  });
  dbId = db.id;
  assert.equal(db.category, "DATABASE");
  assert.equal(db.sections.find((s) => s.title === "Extra")!.fields.find((f) => f.label === "expires")!.value, "2030-04");
  // decrypted with the admin's keys: the same item
  const ring = new KeyRing(admin.keys);
  const items = (await applySync(ring, await admin.api.sync(), {}, true)).items;
  assert.equal(items[db.id].sections[0].fields.find((f) => f.label === "password")!.value, "s3cret");
});

await step("secrets.resolve / resolveAll / inject", async () => {
  assert.equal(await tp.secrets.resolve("opw://Prod/Main DB/password"), "s3cret");
  assert.equal(await tp.secrets.resolve("opw://Prod/Main DB/Extra/port"), "5432");
  assert.deepEqual(await tp.secrets.resolveAll({ HOST: "opw://Prod/Main DB/server", PASS: "opw://Prod/Main DB/password" }), { HOST: "db.internal", PASS: "s3cret" });
  assert.equal(await tp.secrets.inject("postgres://app:{{ opw://$V/Main DB/password }}@{{opw://Prod/Main DB/server}}/app", { V: "Prod" }), "postgres://app:s3cret@db.internal/app");
  await assert.rejects(tp.secrets.resolve("opw://Prod/Main DB/nope"), code("not_found"));
  await assert.rejects(tp.secrets.resolve("op://x/y/z"), code("invalid"));
  await assert.rejects(tp.secrets.resolveAll({ X: "opw://Prod/Nope/password" }), (e: unknown) => e instanceof OpenPasswordError && e.message.startsWith("X: "));
});

await step("items.list / get filters", async () => {
  await tp.items.create({ vault: "Prod", category: "api-credential", title: "Stripe", fields: [{ label: "credential", value: "sk_test_1" }], tags: ["payments"], favorite: true });
  const all = await tp.items.list();
  assert.deepEqual(all.map((i) => i.title), ["Main DB", "Stripe"]);
  assert.deepEqual((await tp.items.list({ categories: ["api-credential"] })).map((i) => i.title), ["Stripe"]);
  assert.deepEqual((await tp.items.list({ tags: ["db"] })).map((i) => i.title), ["Main DB"]);
  assert.deepEqual((await tp.items.list({ favorite: true })).map((i) => i.title), ["Stripe"]);
  assert.deepEqual((await tp.items.list({ search: "main" })).map((i) => i.id), [dbId]);
  assert.equal((await tp.items.get({ vault: "Prod", item: "main db" })).id, dbId);
  assert.ok(all[0].updatedAt instanceof Date);
});

await step("items.update: changes object (history kept) and function form; generated passwords; sign in with", async () => {
  const u = await tp.items.update("Main DB", { fields: [{ label: "password", value: "rotated" }], removeFields: ["Extra.port"], tags: ["db", "prod"] });
  assert.equal(u.history.length, 1);
  assert.equal(u.history[0].snapshot.sections[0].fields.find((f) => f.label === "password")!.value, "s3cret");
  assert.deepEqual(u.sections.find((s) => s.title === "Extra")!.fields.map((f) => f.label), ["expires"]);
  const f = await tp.items.update(dbId, (item) => ({ ...item, title: "Main database" }));
  assert.equal(f.title, "Main database");
  const login = await tp.items.create({ vault: "Prod", title: "Figma", urls: ["https://figma.com"], fields: [{ label: "username", value: "me@corp.com" }], generatePassword: "letters,digits,32", signInWith: ["google:me@corp.com"] });
  const pw = login.sections[0].fields.find((x) => x.purpose === "PASSWORD")!.value;
  assert.match(pw, /^[A-Za-z0-9]{32}$/);
  assert.deepEqual(login.sections[0].fields.filter((x) => x.signIn).map((x) => x.signIn), [{ provider: "google", account: "me@corp.com" }]);
  const rotated = await tp.items.update("Figma", { generatePassword: "memorable,4", removeSignInWith: ["google"] });
  assert.notEqual(rotated.sections[0].fields.find((x) => x.purpose === "PASSWORD")!.value, pw);
  assert.ok(!rotated.sections[0].fields.some((x) => x.signIn));
  assert.match(tp.generatePassword("pin,8"), /^\d{8}$/);
});

await step("documents and file fields: encrypted upload, download, replace, references", async () => {
  const data = new Uint8Array(randomBytes(4096));
  const doc = await tp.documents.create({ vault: "Prod", fileName: "backup.bin", data, tags: ["backups"] });
  assert.equal(doc.category, "DOCUMENT");
  const got = await tp.documents.get(doc.id);
  assert.deepEqual([got.name, got.size], ["backup.bin", 4096]);
  assert.deepEqual(got.data, data);
  await tp.documents.replace(doc.id, { fileName: "backup-2.txt", data: utf8("v2\n") });
  assert.equal(new TextDecoder().decode((await tp.documents.get("backup.bin")).data), "v2\n");
  assert.deepEqual((await tp.documents.list()).map((d) => d.files[0].name), ["backup-2.txt"]);
  await tp.items.create({ vault: "Prod", category: "server", title: "Web", fields: [{ section: "TLS", label: "cert", file: { name: "cert.pem", data: utf8("-----BEGIN CERTIFICATE-----\n") } }] });
  assert.equal(await tp.secrets.resolve("opw://Prod/Web/TLS/cert"), "-----BEGIN CERTIFICATE-----\n");
  assert.equal((await tp.documents.list({ all: true })).length, 2);
});

await step("items.delete (trash, archive, permanent) and restore", async () => {
  await tp.items.delete("Stripe");
  assert.ok(!(await tp.items.list()).some((i) => i.title === "Stripe"));
  assert.equal((await tp.items.list({ includeDeleted: true })).find((i) => i.title === "Stripe")!.state, "deleted");
  await tp.items.restore("Stripe");
  await tp.items.delete("Stripe", { archive: true });
  assert.equal((await tp.items.list({ includeArchived: true })).find((i) => i.title === "Stripe")!.state, "archived");
  await tp.items.delete("Stripe", { permanent: true });
  await assert.rejects(tp.items.get("Stripe"), code("not_found"));
});

await step("concurrent changes: the second writer re-applies its change on top (no lost update)", async () => {
  const other = await createClient({ token: TOKEN });
  await tp.items.list(); // both hold the same version
  await other.items.list();
  await tp.items.update(dbId, { tags: ["db", "prod", "a"] });
  const merged = await other.items.update(dbId, { notes: "from the other client" });
  assert.deepEqual([merged.tags, merged.notes], [["db", "prod", "a"], "from the other client"]);
  await other.close();
});

await step("an expired/rejected service account session is renewed transparently", async () => {
  (tp as unknown as { api: { token: string } }).api.token = "not-a-valid-session";
  assert.equal(await tp.secrets.resolve("opw://Prod/Main database/server"), "db.internal");
});

await step("a person's credentials, with a two-factor callback; close() signs out", async () => {
  const mfa = await admin.api.mfaSetup();
  const p = parseOtp(mfa.uri)!;
  await admin.api.mfaEnable((await totp(p)).code);
  let asked = 0;
  const twoFactor = async () => {
    asked++;
    return (await totp(p, Date.now() + 30_000)).code; // the next step: the current one was just used
  };
  await assert.rejects(createClient({ credentials: { server: SERVER, email: admin.email, secretKey: admin.secretKey, password: admin.password } }), code("auth"));
  const me = await createClient({ credentials: { server: SERVER, email: admin.email, secretKey: admin.secretKey, password: admin.password, twoFactor } });
  assert.equal(asked, 1);
  assert.deepEqual((await me.vaults.list()).map((v) => v.name).sort(), ["Personal", "Prod"]);
  assert.equal(await me.secrets.resolve("opw://Prod/Main database/password"), "rotated");
  const before = (await admin.api.sessions()).length;
  await me.close();
  assert.equal((await admin.api.sessions()).length, before - 1, "signed out");
  await assert.rejects(me.items.list(), code("auth"));
  await assert.rejects(createClient({ credentials: { server: SERVER, email: admin.email, secretKey: admin.secretKey, password: "wrong" } }), code("auth"));
});

if (CLI) {
  await step("cliSession: reuses the session `opw signin` created", async () => {
    const cfg = fs.mkdtempSync(path.join(os.tmpdir(), "opw-sdk-cli-"));
    const env = { ...process.env, OPENPASSWORD_CONFIG_DIR: cfg, OPENPASSWORD_KEYCHAIN: "0" };
    // a person without two-factor, so the CLI can sign in non-interactively
    const bob = await signup(`sdk-bob-${run}@example.com`, "bob password 12345");
    const out = await new Promise<string>((resolve, reject) => {
      const child = spawn(process.execPath, [CLI, "signin", "--server", SERVER, "--email", bob.email], { env, stdio: ["pipe", "pipe", "pipe"] });
      let o = "";
      let e = "";
      child.stdout.on("data", (d) => (o += d));
      child.stderr.on("data", (d) => (e += d));
      child.on("close", (c) => (c === 0 ? resolve(o) : reject(new Error(e))));
      child.stdin.end(`${bob.secretKey}\n${bob.password}\n`);
    });
    const m = /export (OPENPASSWORD_SESSION_\w+)="([^"]+)"/.exec(out)!;
    process.env.OPENPASSWORD_CONFIG_DIR = cfg;
    process.env.OPENPASSWORD_KEYCHAIN = "0";
    process.env[m[1]] = m[2];
    const viaCli = await createClient({ cliSession: true });
    assert.deepEqual([viaCli.kind, viaCli.user.email], ["user", bob.email]);
    await viaCli.items.create({ title: "From the SDK", fields: [{ label: "password", value: "x1" }] });
    assert.equal(await viaCli.secrets.resolve("opw://Personal/From the SDK/password"), "x1");
    await viaCli.close(); // doesn't end the CLI's session
    const again = await createClient({ cliSession: true });
    assert.equal((await again.items.list()).length, 1);
    delete process.env[m[1]];
    await assert.rejects(createClient({ cliSession: true }), code("auth"));
    fs.rmSync(cfg, { recursive: true, force: true });
  });
}

await step("no credentials → auth error; a closed client refuses calls", async () => {
  const saved = process.env.OPENPASSWORD_SERVICE_ACCOUNT_TOKEN;
  delete process.env.OPENPASSWORD_SERVICE_ACCOUNT_TOKEN;
  await assert.rejects(createClient(), code("auth"));
  if (saved) process.env.OPENPASSWORD_SERVICE_ACCOUNT_TOKEN = saved;
  await assert.rejects(createClient({ token: "opw_sa_bogus" }), code("auth"));
  await tp.close();
  await assert.rejects(tp.secrets.resolve("opw://Prod/Main database/server"), code("auth"));
});

console.log(`\n${passed} passed`);
