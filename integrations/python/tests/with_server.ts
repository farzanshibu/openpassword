/**
 * End-to-end fixture for the native Python SDK (src/openpassword): on a running OpenPassword server it makes an
 * account, vaults (one reached through a group), a service account and items with the TypeScript SDK, runs a
 * command (the Python test) with the details in its environment, then checks with the TypeScript SDK that what the
 * Python SDK wrote reads back the same, and that no value it wrote is in the server's data directory in plain text.
 *
 *   node --experimental-strip-types --no-warnings integrations/python/tests/with_server.ts \
 *     --server http://127.0.0.1:3101 --data <server data dir> -- python3 integrations/python/tests/e2e_native.py
 *
 * The command gets OPENPASSWORD_SERVICE_ACCOUNT_TOKEN, OPW_TEST_SERVER, OPW_TEST_EMAIL / OPW_TEST_PASSWORD /
 * OPW_TEST_SECRET_KEY (the account's owner), OPW_TEST_SEED (seeded values and ids, JSON) and OPW_TEST_OUT (a file
 * where it writes what it created, for the checks afterwards). Use a throwaway server: the test adds an account.
 */
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import {
  ApiClient,
  createAccountMaterial,
  createSharedKeypair,
  fromB64,
  generateSecretKey,
  groupAad,
  importPublicKey,
  newId,
  newVaultRecord,
  randomBytes,
  toB64Url,
  utf8,
  wrapVaultKey,
} from "../../../packages/core/src/index.ts";
import { createClient } from "../../../packages/sdk/src/index.ts";

const split = process.argv.indexOf("--");
if (split === -1) throw new Error("Put the command to run after --");
const options = process.argv.slice(2, split);
const command = process.argv.slice(split + 1);
const arg = (n: string) => {
  const i = options.indexOf(`--${n}`);
  return i === -1 ? undefined : options[i + 1];
};
const SERVER = (arg("server") ?? "http://127.0.0.1:3101").replace(/\/+$/, "");
const DATA = arg("data");
if (!DATA) throw new Error("--data <server data dir> is required (sign-up emails are read from its outbox)");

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

// ── an account with an owner, vaults and a service account ──
const run = `${Date.now().toString(36)}-${toB64Url(randomBytes(4)).toLowerCase().replace(/[^a-z0-9]/g, "")}`;
const email = `py-native-${run}@example.com`;
const password = `py native e2e ✓ ${toB64Url(randomBytes(6))}`;
const secretKey = generateSecretKey();
const admin = new ApiClient({ baseUrl: SERVER });
const { verificationId } = await admin.signupEmail(email);
await new Promise((r) => setTimeout(r, 200));
const { emailToken } = await admin.signupEmailVerify(verificationId, emailCode(email));
const m = await createAccountMaterial(email, password, secretKey);
const personal = await newVaultRecord({ name: "Personal", description: "", icon: "personal", color: "#4f7cff" }, "personal", m.keys.publicKey);
admin.token = (
  await admin.signup({
    account: { name: `Python ${run}`, type: "business" },
    user: { name: "Owner", email },
    salt: m.salt,
    iterations: m.iterations,
    verifier: m.verifier,
    keyset: m.keyset,
    vault: { id: personal.record.id, encAttrs: personal.record.encAttrs, encVaultKey: personal.record.encVaultKey },
    deviceName: "python native e2e",
    emailToken,
  })
).token;

const svcEmail = `svc-py-${run}@service.openpassword.local`;
const svcSecretKey = generateSecretKey();
const svcPassword = toB64Url(randomBytes(30));
const svc = await createAccountMaterial(svcEmail, svcPassword, svcSecretKey);
const sa = await admin.createServiceAccount({ name: "Python", email: svcEmail, salt: svc.salt, iterations: svc.iterations, verifier: svc.verifier, keyset: svc.keyset });
const svcPublic = await importPublicKey(svc.keyset.publicKey);

const vaults: Record<string, { id: string; key: CryptoKey }> = {};
for (const name of ["Automation", "Hidden", "Viewer", "Team"]) {
  const v = await newVaultRecord({ name, description: `${name} vault`, icon: "cloud", color: "#30a46c" }, "shared", m.keys.publicKey);
  await admin.createVault(v.record);
  vaults[name] = { id: v.record.id, key: v.key };
}
await admin.grantVault(vaults.Automation.id, { userId: sa.id, permission: "edit", encVaultKey: await wrapVaultKey(vaults.Automation.key, svcPublic) });
// "View items" only: concealed values are refused by the apps and the SDKs
await admin.grantVault(vaults.Viewer.id, { userId: sa.id, permissions: 1, permission: "view", encVaultKey: await wrapVaultKey(vaults.Viewer.key, svcPublic) });
// "Team" through a group the service account is in: group key wrapped to it, vault key wrapped to the group
const gid = newId();
const group = await createSharedKeypair(groupAad(gid));
await admin.createGroup({ id: gid, name: "Robots", description: "", publicKey: group.publicKeyJwk, encPrivateKey: group.encPrivateKey, keys: [{ userId: (await admin.me()).user.id, encGroupKey: await wrapVaultKey(group.holderKey, m.keys.publicKey) }] });
await admin.grantVaultGroup(vaults.Team.id, { groupId: gid, permission: "edit", encVaultKey: await wrapVaultKey(vaults.Team.key, group.publicKey) });
await admin.updateGroup(gid, { memberIds: [sa.id], keys: [{ userId: sa.id, encGroupKey: await wrapVaultKey(group.holderKey, svcPublic) }] });

const SA_TOKEN = "opw_sa_" + toB64Url(utf8(JSON.stringify({ v: 1, url: SERVER, email: svcEmail, secretKey: svcSecretKey, password: svcPassword })));

// ── data, written with the TypeScript SDK ──
const seed = {
  password: `db-pass-%-${toB64Url(randomBytes(9))}`,
  apiKey: `sk_live_${toB64Url(randomBytes(12))}`,
  pem: "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkq\n-----END PRIVATE KEY-----\n",
  binary: toB64Url(randomBytes(64)),
  hidden: `hidden-${toB64Url(randomBytes(9))}`,
  viewer: `viewer-${toB64Url(randomBytes(9))}`,
  team: `team-${toB64Url(randomBytes(9))}`,
  notes: `notes ü ${toB64Url(randomBytes(6))}`,
};
const ids: Record<string, string> = {};
const sdk = await createClient({ token: SA_TOKEN });
assert.deepEqual((await sdk.vaults.list()).map((v) => v.name).sort(), ["Automation", "Team", "Viewer"]);
await sdk.environments.create({ vault: "Automation", name: "Production", variables: { API_KEY: seed.apiKey, REGION: { value: "eu-west-1", secret: false } } });
ids.db = (
  await sdk.items.create({
    vault: "Automation",
    category: "login",
    title: "db",
    tags: ["prod/db"],
    notes: seed.notes,
    urls: ["db.example.com"],
    fields: [
      { label: "username", value: "app" },
      { label: "password", type: "concealed", value: seed.password },
      { label: "one-time password", type: "otp", value: "JBSWY3DPEHPK3PXP" },
      { section: "Server", label: "port", value: "5432" },
    ],
  })
).id;
ids.files = (await sdk.items.create({ vault: "Automation", category: "server", title: "files", fields: [{ label: "pem", file: { name: "key.pem", data: utf8(seed.pem) } }, { label: "blob", file: { name: "blob.bin", data: fromB64(seed.binary) } }] })).id;
for (let i = 0; i < 2; i++) await sdk.items.create({ vault: "Automation", category: "password", title: "twin", fields: [{ label: "password", type: "concealed", value: `twin-${i}` }] });
ids.team = (await sdk.items.create({ vault: "Team", category: "api-credential", title: "robot", fields: [{ label: "credential", value: seed.team }] })).id;
await sdk.close();
const owner = await createClient({ credentials: { server: SERVER, email, secretKey, password } });
ids.viewer = (await owner.items.create({ vault: "Viewer", category: "login", title: "viewer-login", fields: [{ label: "username", value: "viewer-user" }, { label: "password", value: seed.viewer }] })).id;
ids.hidden = (await owner.items.create({ vault: "Hidden", category: "login", title: "hidden-login", fields: [{ label: "password", value: seed.hidden }] })).id;
await owner.close();

// ── the Python test ──
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "opw-py-native-"));
const outFile = path.join(tmp, "out.json");
let code = 1;
try {
  console.log(`seeded ${SERVER} (account ${email}) → ${command.join(" ")}`);
  const child = spawn(command[0], command.slice(1), {
    stdio: "inherit",
    env: {
      ...process.env,
      OPENPASSWORD_SERVICE_ACCOUNT_TOKEN: SA_TOKEN,
      OPW_TEST_SERVER: SERVER,
      OPW_TEST_EMAIL: email,
      OPW_TEST_PASSWORD: password,
      OPW_TEST_SECRET_KEY: secretKey,
      OPW_TEST_SEED: JSON.stringify({ ...seed, ids, vaults: Object.fromEntries(Object.entries(vaults).map(([k, v]) => [k, v.id])) }),
      OPW_TEST_OUT: outFile,
    },
  });
  code = await new Promise<number>((resolve, reject) => child.on("error", reject).on("close", (c) => resolve(c ?? 1)));
  if (code !== 0) throw new Error(`the Python test failed (exit ${code})`);

  // ── what Python wrote, read back with the TypeScript SDK ──
  const out = JSON.parse(fs.readFileSync(outFile, "utf8")) as {
    items: { id: string; vault: string; title: string; category: string; notes: string; tags: string[]; urls: string[]; fields: { section: string | null; label: string; type: string; value: string }[]; file?: { label: string; name: string; data: string }; history: number }[];
    plaintext: string[];
  };
  assert.ok(out.items.length >= 2, "the Python test reports what it created");
  const check = await createClient({ token: SA_TOKEN });
  for (const want of out.items) {
    const item = await check.items.get({ vault: want.vault, item: want.id });
    assert.equal(item.title, want.title);
    assert.equal(item.category, want.category);
    assert.equal(item.notes, want.notes);
    assert.deepEqual(item.tags, want.tags);
    assert.deepEqual(item.websites.map((w) => w.url), want.urls);
    assert.equal(item.history.length, want.history);
    for (const f of want.fields) {
      const section = f.section === null ? item.sections[0] : item.sections.find((s) => s.title === f.section);
      const field = section?.fields.find((x) => x.label === f.label);
      assert.ok(field, `${want.title}: no field ${f.label}`);
      assert.equal(field.type, f.type, `${want.title}.${f.label} type`);
      assert.equal(field.value, f.value, `${want.title}.${f.label} value`);
    }
    if (want.file) {
      const doc = await check.documents.get({ vault: want.vault, item: want.id }, { fileName: want.file.name });
      assert.deepEqual(Buffer.from(doc.data), Buffer.from(want.file.data, "base64"));
      assert.equal(await check.secrets.resolve(`opw://${want.vault}/${want.id}/${want.file.label}`), Buffer.from(want.file.data, "base64").toString("utf8"));
    }
    for (const f of want.fields) {
      if (f.type === "concealed" || f.type === "text") assert.equal(await check.secrets.resolve(`opw://${want.vault}/${want.id}/${f.section ? `${f.section}/` : ""}${f.label}`), f.value);
    }
  }
  await check.close();
  console.log(`TypeScript SDK read back ${out.items.length} items the Python SDK wrote: same fields, values, files and history`);

  // ── the server only ever got ciphertext ──
  const needles = [...out.plaintext, seed.password, seed.apiKey, seed.hidden, seed.viewer, seed.team, password, svcPassword].map((s) => Buffer.from(s, "utf8"));
  let scanned = 0;
  const walk = (dir: string) => {
    for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
      const p = path.join(dir, e.name);
      if (e.isDirectory()) {
        if (e.name !== "outbox") walk(p);
      } else if (e.isFile()) {
        const bytes = fs.readFileSync(p);
        scanned += bytes.length;
        for (const n of needles) assert.ok(!bytes.includes(n), `${p} holds a value in plain text`);
      }
    }
  };
  walk(DATA);
  console.log(`server data directory: ${(scanned / 1e6).toFixed(1)} MB scanned, none of ${needles.length} values in plain text`);
} finally {
  fs.rmSync(tmp, { recursive: true, force: true });
}
process.exit(code);
