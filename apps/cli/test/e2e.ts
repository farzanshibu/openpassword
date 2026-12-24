/**
 * End-to-end test: drives the real CLI (the node bundle or a compiled binary) against a running server.
 *
 *   node --experimental-strip-types --no-warnings test/e2e.ts \
 *     --server http://127.0.0.1:3410 --data <server data dir> [--cli "node dist/opw.mjs" | --cli dist/bin/opw-darwin-arm64] [--keychain]
 *
 * The server's data dir is needed to read sign-up verification emails from its outbox. Each run uses fresh
 * accounts and fresh config dirs; nothing touches ~/.config/opw or the OS keychain (OPENPASSWORD_KEYCHAIN=0), except
 * the optional keychain step (--keychain), which removes what it adds.
 */
import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { generateKeyPairSync, randomBytes as nodeRandomBytes } from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  ApiClient,
  KeyRing,
  applySync,
  convertSshKey,
  createAccountMaterial,
  decryptJSON,
  encodeSetupCode,
  encryptItem,
  generateSecretKey,
  importPublicKey,
  deriveShareSecret,
  newId,
  newItem,
  parseOtp,
  randomBytes,
  toB64Url,
  totp,
  utf8,
  wrapVaultKey,
  type Item,
} from "../../../packages/core/src/index.ts";
import { OtpClock, Proxy, createAccount, json, mkTemp, ok, runCli, runCliBytes, type Runner, type TestAccount } from "./e2e-lib.ts";

const here = path.dirname(fileURLToPath(import.meta.url));
const arg = (name: string, def?: string) => {
  const i = process.argv.indexOf(`--${name}`);
  return i !== -1 ? process.argv[i + 1] : def;
};
const SERVER = arg("server", process.env.E2E_SERVER ?? "http://127.0.0.1:3410")!;
const DATA = arg("data", process.env.E2E_DATA);
if (!DATA) throw new Error("--data <server data dir> is required (sign-up emails are read from its outbox)");
const CLI = (arg("cli", process.env.E2E_CLI) ?? `node ${path.join(here, "..", "dist", "opw.mjs")}`).split(" ");
const WITH_KEYCHAIN = process.argv.includes("--keychain");
const SCRATCH = arg("tmp", path.join(os.tmpdir(), "opw-cli-e2e"))!;
fs.mkdirSync(SCRATCH, { recursive: true });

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

const proxy = new Proxy(SERVER);
await proxy.start();
const work = mkTemp(SCRATCH, "run");
const newEnv = (name: string): NodeJS.ProcessEnv => ({
  PATH: process.env.PATH,
  HOME: work,
  OPENPASSWORD_CONFIG_DIR: path.join(work, name),
  OPENPASSWORD_KEYCHAIN: "0",
  NO_COLOR: "1",
  OPENPASSWORD_TIMEOUT_MS: "15000",
  TMPDIR: work,
});
const configDir = path.join(work, "config");
const cli: Runner = { command: CLI, env: newEnv("config") };
console.log(`opw e2e: ${CLI.join(" ")} → ${SERVER} (via proxy ${proxy.url})\n  work dir ${work}`);

const PASSWORD = "correct horse battery staple 42";
const alice = await createAccount(proxy.url, DATA, `cli-alice-${run}@example.com`, PASSWORD);
await alice.api.updatePolicies({ autoLockMinutes: 1440 }); // sessions are capped by the auto-lock policy
const mfa = await alice.api.mfaSetup();
const otp = new OtpClock(mfa.uri);
const { recoveryCodes } = await alice.api.mfaEnable(await otp.next());

let SESSION_VAR = "";
function setSession(r: Runner, stdout: string) {
  const m = /^export (OPENPASSWORD_SESSION_[A-Za-z0-9_]+)="([^"]+)"$/m.exec(stdout);
  assert.ok(m, `signin printed an export line:\n${stdout}`);
  if (r === cli) SESSION_VAR = m[1];
  r.env[m[1]] = m[2];
  return m[2];
}
const lines = (...l: string[]) => l.join("\n") + "\n";
const tmpFile = (name: string, content: string | Uint8Array) => {
  const p = path.join(work, name);
  fs.writeFileSync(p, content);
  return p;
};

/** what the server holds, decrypted with alice's keys (to check what the CLI wrote) */
async function serverItems(a: TestAccount): Promise<Record<string, Item>> {
  const ring = new KeyRing(a.keys);
  return (await applySync(ring, await a.api.sync(), {}, true)).items;
}

// ───────────────────────────── accounts & sessions ─────────────────────────────

await step("signin: server, email, Secret Key, password and two-factor code (piped)", async () => {
  const res = await ok(cli, ["signin"], { input: lines(proxy.url, alice.email, alice.secretKey, alice.password, await otp.next()) });
  setSession(cli, res.stdout);
  assert.match(res.stderr, /Signed in to/);
  assert.doesNotMatch(res.stdout + res.stderr, new RegExp(alice.password));
  assert.doesNotMatch(res.stdout + res.stderr, new RegExp(alice.secretKey));
  // nothing secret on disk, and every file is private
  for (const f of fs.readdirSync(configDir, { recursive: true }).map(String)) {
    const p = path.join(configDir, f);
    if (!fs.statSync(p).isFile()) continue;
    const text = fs.readFileSync(p, "utf8");
    assert.ok(!text.includes(alice.password), `${f} doesn't hold the password`);
    assert.ok(!text.includes(cli.env[SESSION_VAR]!), `${f} doesn't hold the session secret`);
    if (process.platform !== "win32") assert.equal(fs.statSync(p).mode & 0o077, 0, `${f} is private`);
  }
});

await step("whoami, account list (human and JSON)", async () => {
  const w = await json<{ email: string; offline: boolean; session: string; kind: string }>(cli, ["whoami"]);
  assert.deepEqual([w.email, w.kind, w.offline, w.session], [alice.email, "user", false, "env"]);
  assert.match((await ok(cli, ["whoami"])).stdout, new RegExp(alice.email));
  const list = await json<{ email: string; status: string }[]>(cli, ["account", "list"]);
  assert.deepEqual(list.map((a) => [a.email, a.status]), [[alice.email, "signed in"]]);
  assert.match((await ok(cli, ["account", "list"])).stdout, /signed in/);
});

await step("no session in this shell → exit 3; a wrong session secret → exit 3", async () => {
  const res = await runCli(cli, ["item", "list"], { env: { [SESSION_VAR]: "" } });
  assert.equal(res.code, 3);
  assert.match(res.stderr, /eval \$\(opw signin/);
  const bad = await runCli(cli, ["item", "list"], { env: { [SESSION_VAR]: toB64Url(randomBytes(32)) } });
  assert.equal(bad.code, 3);
});

await step("signin with a valid session hands out the same session (no password)", async () => {
  const before = cli.env[SESSION_VAR];
  const res = await ok(cli, ["signin"]);
  assert.equal(setSession(cli, res.stdout), before);
  assert.match(res.stderr, /Already signed in/);
  const raw = await ok(cli, ["signin", "--raw"]);
  assert.equal(raw.stdout.trim(), before);
  const fish = await ok(cli, ["signin", "--shell", "fish"]);
  assert.match(fish.stdout, /^set -gx OPENPASSWORD_SESSION_\w+ "/);
});

await step("wrong password → exit 3; wrong two-factor code → exit 3", async () => {
  const other = { command: CLI, env: newEnv("config-wrong") };
  const r1 = await runCli(other, ["signin", "--server", proxy.url, "--email", alice.email], { input: lines(alice.secretKey, "not the password") });
  assert.equal(r1.code, 3, r1.stderr);
  const r2 = await runCli(other, ["signin", "--server", proxy.url, "--email", alice.email], { input: lines(alice.secretKey, alice.password, "000000") });
  assert.equal(r2.code, 3, r2.stderr);
  assert.match(r2.stderr, /code/i);
});

// ───────────────────────────── vaults ─────────────────────────────

let engId = "";
await step("vault create / list / get / edit / delete / user list", async () => {
  const created = await json<{ id: string; name: string }>(cli, ["vault", "create", "Engineering", "--description", "Team secrets", "--icon", "code"]);
  engId = created.id;
  assert.equal(created.name, "Engineering");
  const list = await json<{ name: string; permission: string; type: string }[]>(cli, ["vault", "list"]);
  assert.deepEqual(list.map((v) => v.name).sort(), ["Engineering", "Personal"]);
  const got = await json<{ description: string; icon: string }>(cli, ["vault", "get", "Engineering"]);
  assert.deepEqual([got.description, got.icon], ["Team secrets", "code"]);
  await ok(cli, ["vault", "edit", "Engineering", "--name", "Eng", "--color", "#30a46c", "--travel-safe"]);
  const edited = await json<{ name: string; color: string; travelSafe: boolean }>(cli, ["vault", "get", engId]);
  assert.deepEqual([edited.name, edited.color, edited.travelSafe], ["Eng", "#30a46c", true]);
  assert.match((await ok(cli, ["vault", "list"])).stdout, /Eng\s+shared\s+manage/);
  await ok(cli, ["vault", "create", "Temp"]);
  await ok(cli, ["vault", "delete", "Temp"]);
  assert.ok(!(await json<{ name: string }[]>(cli, ["vault", "list"])).some((v) => v.name === "Temp"));
  const users = await json<{ email: string; permission: string }[]>(cli, ["vault", "user", "list", "Eng"]);
  assert.deepEqual(users.map((u) => [u.email, u.permission]), [[alice.email, "manage"]]);
  assert.equal((await runCli(cli, ["vault", "get", "Nope"])).code, 4);
  assert.equal((await runCli(cli, ["vault", "delete", "Personal"])).code, 2);
});

// ───────────────────────────── items ─────────────────────────────

const OTP_URI = "otpauth://totp/GitHub:alice?secret=JBSWY3DPEHPK3PXP&issuer=GitHub";
const GH_PASSWORD = "hunter2-very-secret-Pw!";
let ghId = "";
await step("item create (login with sections, OTP, tags, favorite)", async () => {
  const it = await json<{ id: string; title: string; category: string; vault: { name: string }; favorite: boolean; tags: string[]; fields: { label: string; value: string | null; concealed?: boolean; reference: string; section: { label: string } }[] }>(cli, [
    "item", "create", "--category", "login", "--title", "GitHub", "--url", "https://github.com", "--tags", "Work,Dev", "--favorite",
    "username=alice", `password[password]=${GH_PASSWORD}`, `one-time password[otp]=${OTP_URI}`, "Security.recovery code[password]=rc-123-456",
  ]);
  ghId = it.id;
  assert.deepEqual([it.title, it.category, it.vault.name, it.favorite, it.tags], ["GitHub", "LOGIN", "Personal", true, ["Work", "Dev"]]);
  const pw = it.fields.find((f) => f.label === "password")!;
  assert.equal(pw.value, null, "concealed values are hidden in JSON without --reveal");
  assert.equal(pw.reference, "opw://Personal/GitHub/password");
  assert.equal(it.fields.find((f) => f.label === "recovery code")!.reference, "opw://Personal/GitHub/Security/recovery code");
  // the server holds exactly this (decrypted with alice's keys)
  const onServer = (await serverItems(alice))[ghId];
  assert.equal(onServer.sections[0].fields.find((f) => f.purpose === "PASSWORD")!.value, GH_PASSWORD);
});

await step("item get: concealed hidden unless --reveal; --fields; --otp", async () => {
  const human = await ok(cli, ["item", "get", "GitHub"]);
  assert.match(human.stdout, /\[concealed\]/);
  assert.ok(!human.stdout.includes(GH_PASSWORD));
  assert.ok((await ok(cli, ["item", "get", "GitHub", "--reveal"])).stdout.includes(GH_PASSWORD));
  assert.equal((await ok(cli, ["item", "get", "GitHub", "--fields", "username"])).stdout, "alice\n");
  const hidden = await runCli(cli, ["item", "get", "GitHub", "--fields", "password"]);
  assert.equal(hidden.code, 2);
  assert.match(hidden.stderr, /--reveal/);
  assert.equal((await ok(cli, ["item", "get", "GitHub", "--fields", "label=username,label=password", "--reveal"])).stdout, `alice,${GH_PASSWORD}\n`);
  assert.equal((await ok(cli, ["item", "get", ghId, "--fields", "Security.recovery code", "--reveal"])).stdout, "rc-123-456\n");
  const p = parseOtp(OTP_URI)!;
  const codes = await Promise.all([-30_000, 0, 30_000].map(async (d) => (await totp(p, Date.now() + d)).code));
  assert.ok(codes.includes((await ok(cli, ["item", "get", "GitHub", "--otp"])).stdout.trim()));
  assert.ok(codes.includes((await ok(cli, ["totp", "GitHub"])).stdout.trim()));
  const j = await json<{ fields: { label: string; totp?: string }[] }>(cli, ["item", "get", "GitHub"]);
  assert.ok(codes.includes(j.fields.find((f) => f.label === "one-time password")!.totp!));
  assert.equal((await runCli(cli, ["item", "get", "No such item"])).code, 4);
  assert.equal((await ok(cli, ["item", "get", "github.com", "--fields", "username"])).stdout, "alice\n", "website host lookup");
});

await step("item create --generate-password (recipes), --dry-run, defaults", async () => {
  const mem = await json<{ id: string; fields: { label: string; value: string }[] }>(cli, ["item", "create", "--category", "password", "--title", "Router admin", "--generate-password=memorable,4,separator=period", "--reveal"]);
  assert.match(mem.fields.find((f) => f.label === "password")!.value, /^[A-Za-z]+(\.[A-Za-z]+){3}$/);
  const rnd = await json<{ fields: { label: string; value: string }[] }>(cli, ["item", "create", "--category", "login", "--title", "Rnd", "--generate-password=letters,digits,32", "--reveal"]);
  assert.match(rnd.fields.find((f) => f.label === "password")!.value, /^[A-Za-z0-9]{32}$/);
  const dry = await ok(cli, ["item", "create", "--category", "secure-note", "--title", "Dry", "--dry-run"]);
  assert.match(dry.stderr, /Dry run/);
  assert.equal((await runCli(cli, ["item", "get", "Dry"])).code, 4);
  assert.equal((await runCli(cli, ["item", "create", "--title", "x"])).code, 2, "category required");
  assert.equal((await runCli(cli, ["item", "create", "--category", "nope"])).code, 2);
  assert.equal((await runCli(cli, ["item", "create", "--category", "login", "--generate-password=bogus"])).code, 2);
});

let fieldsItemId = "";
await step("every field type (assignments) incl. file attachment and reference", async () => {
  const ssh = await json<{ fields: { type: string; value: string }[] }>(cli, ["item", "create", "--category", "ssh-key", "--title", "deploy key", "--ssh-generate-key", "--reveal"]);
  const key = ssh.fields.find((f) => f.type === "sshKey")!.value;
  assert.match(key, /BEGIN OPENSSH PRIVATE KEY/);
  const attach = tmpFile("attachment.txt", "attached file contents\n");
  const it = await json<{ id: string; fields: { label: string; type: string; value: string | null; section: { label: string }; address?: object; ref?: { id: string }; file?: { name: string } }[] }>(cli, [
    "item", "create", "--category", "secure-note", "--title", "All the fields", "--reveal",
    "All.text=plain", "All.secret[password]=s3cret", "All.mail[email]=a@b.co", "All.site[url]=https://x.test", "All.tel[phone]=+1 555 0100",
    "All.day[date]=2027-01-31", "All.month[monthYear]=03/2028", `All.otp[otp]=${OTP_URI}`, "All.home[address]=1 Main St, Springfield, IL, 62701, US",
    "All.choice[menu]=b", "All.multi[multiline]=line 1\nline 2", `All.key[sshKey]=${key}`, "All.card[creditCardNumber]=4111 1111 1111 1111",
    "All.brand[creditCardType]=Visa", "All.link[reference]=GitHub", `All.doc[file]=${attach}`, "All.gone[text]=x", "All.gone[delete]",
    "e\\.g\\. dotted=yes", "notesPlain=the notes",
  ]);
  fieldsItemId = it.id;
  const by = (l: string) => it.fields.find((f) => f.label === l)!;
  const types = Object.fromEntries(it.fields.map((f) => [f.label, f.type]));
  assert.deepEqual(types, { text: "text", secret: "concealed", mail: "email", site: "url", tel: "phone", day: "date", month: "monthYear", otp: "otp", home: "address", choice: "menu", multi: "multiline", key: "sshKey", card: "creditCardNumber", brand: "creditCardType", link: "reference", doc: "file", "e.g. dotted": "text" });
  assert.equal(by("month").value, "2028-03");
  assert.equal(by("card").value, "4111111111111111");
  assert.equal(by("link").ref!.id, ghId);
  assert.equal(by("doc").file!.name, "attachment.txt");
  assert.deepEqual(by("home").address, { street: "1 Main St", city: "Springfield", state: "IL", zip: "62701", country: "US" });
  assert.equal((await ok(cli, ["read", `opw://Personal/${it.id}/All/doc`])).stdout, "attached file contents\n", "file fields print their exact content");
  const bad = await runCli(cli, ["item", "create", "--category", "login", "x.day[date]=31/01/2027"]);
  assert.equal(bad.code, 2);
  assert.equal((await runCli(cli, ["item", "create", "--category", "login", "pk[passkey]=x"])).code, 2, "passkeys can't be set");
});

await step("item template list/get for all 23 categories → item create --template (file and stdin)", async () => {
  const cats = await json<{ slug: string; name: string }[]>(cli, ["item", "template", "list"]);
  assert.equal(cats.length, 23);
  for (const c of cats) {
    const t = JSON.parse((await ok(cli, ["item", "template", "get", c.slug])).stdout) as { title: string; vault: string; fields: { type: string; value: string; label: string }[] };
    t.title = `T ${c.name}`;
    t.vault = "Eng";
    const first = t.fields.find((f) => ["text", "concealed", "email", "url", "phone", "multiline"].includes(f.type));
    if (first) first.value = `v-${c.slug}`;
    const file = tmpFile(`tpl-${c.slug}.json`, JSON.stringify(t));
    const made = await json<{ title: string; category: string; vault: { name: string }; fields: { label: string; value: string | null }[] }>(cli, ["item", "create", "--template", file, "--reveal"]);
    assert.equal(made.title, `T ${c.name}`);
    assert.equal(made.vault.name, "Eng");
    if (first) assert.equal(made.fields.find((f) => f.label === first.label)!.value, `v-${c.slug}`, c.slug);
  }
  const viaStdin = await json<{ title: string; fields: { label: string; value: string | null }[] }>(cli, ["item", "create", "--template", "-", "--reveal"], {
    input: JSON.stringify({ category: "api-credential", title: "Stripe", fields: [{ label: "credential", type: "concealed", value: "sk_test_123" }, { label: "type", value: "api key" }] }),
  });
  assert.deepEqual([viaStdin.title, viaStdin.fields.find((f) => f.label === "credential")!.value, viaStdin.fields.find((f) => f.label === "type")!.value], ["Stripe", "sk_test_123", "api key"]);
  const out = path.join(work, "card-template.json");
  await ok(cli, ["item", "template", "get", "credit-card", "-o", out]);
  assert.equal((await runCli(cli, ["item", "template", "get", "credit-card", "-o", out])).code, 2, "won't overwrite without --force");
});

await step("passkeys: shown in item get/list (never the private key), kept by edits", async () => {
  const pair = (await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"])) as CryptoKeyPair;
  const jwk = await crypto.subtle.exportKey("jwk", pair.privateKey);
  const item = newItem("LOGIN", alice.personalVaultId, alice.userId);
  item.title = "Passkey site";
  item.sections[0].fields[0].value = "pk-user";
  item.sections[0].fields.push({
    id: newId(),
    type: "passkey",
    label: "passkey",
    value: "",
    passkey: { credentialId: toB64Url(randomBytes(16)), rpId: "passkeys.example", rpName: "Passkeys Example", userHandle: toB64Url(randomBytes(8)), userName: "pk-user", userDisplayName: "PK User", privateKeyJwk: jwk, publicKeyCose: "", signCount: 0, createdAt: Date.now() - 86_400_000 },
  });
  const ring = new KeyRing(alice.keys);
  await applySync(ring, await alice.api.sync(), {}, true);
  const e = await encryptItem(ring.vaultKeys.get(alice.personalVaultId)!, item);
  await alice.api.putItem(item.id, { vaultId: item.vaultId, ...e, baseVersion: 0 });
  const human = await ok(cli, ["item", "get", "Passkey site", "--reveal"]);
  assert.match(human.stdout, /Passkeys\n\s+passkeys\.example — pk-user/);
  const j = await ok(cli, ["item", "get", "Passkey site", "--reveal", "--format", "json"]);
  assert.ok(!j.stdout.includes(String(jwk.d)), "the private key never leaves");
  const parsed = JSON.parse(j.stdout) as { passkeys: { rpId: string; userName: string }[] };
  assert.deepEqual(parsed.passkeys.map((p) => [p.rpId, p.userName]), [["passkeys.example", "pk-user"]]);
  assert.match((await ok(cli, ["item", "list"])).stdout, /passkey: passkeys\.example/);
  const listed = await json<{ id: string; passkeys: { rpId: string }[] }[]>(cli, ["item", "list"]);
  assert.equal(listed.find((i) => i.id === item.id)!.passkeys[0].rpId, "passkeys.example");
  await ok(cli, ["item", "edit", "Passkey site", "--title", "Passkey site 2", "username=pk-user2"]);
  const after = (await serverItems(alice))[item.id];
  const pk = after.sections[0].fields.find((f) => f.type === "passkey")!;
  assert.equal(pk.passkey!.privateKeyJwk.d, jwk.d, "edits keep the passkey intact");
  assert.equal((await runCli(cli, ["item", "edit", item.id, "passkey[delete]"])).code, 2);
  assert.equal((await runCli(cli, ["read", `opw://Personal/${item.id}/passkey`])).code, 2);
});

await step("sign in with: --sign-in-with (auto-linked account item), --sign-in-with-item, templates, get/list, read, remove", async () => {
  const google = await json<{ id: string }>(cli, ["item", "create", "--category", "login", "--title", "Google", "--url", "https://accounts.google.com", "username=me@gmail.com", "--generate-password"]);
  type SI = { provider: { id: string; name: string }; account: string | null; item: { id: string; title: string } | null };
  const figma = await json<{ id: string; signInWith: SI[]; fields: { type: string; signIn?: { provider: string } }[] }>(cli, ["item", "create", "--category", "login", "--title", "Figma", "--url", "https://figma.com", "--sign-in-with", "google:me@gmail.com"]);
  assert.deepEqual(figma.signInWith.map((m) => [m.provider.id, m.account, m.item?.id]), [["google", "me@gmail.com", google.id]], "the Google account item is linked automatically");
  assert.ok(figma.fields.some((f) => f.type === "reference" && f.signIn?.provider === "google"));
  const human = (await ok(cli, ["item", "get", "Figma"])).stdout;
  assert.match(human, /Sign in with\n\s+Google · me@gmail\.com \(account item: Google/);
  assert.match((await ok(cli, ["item", "list", "--search", "figma"])).stdout, /sign in with Google/);
  assert.deepEqual((await json<{ title: string; signInWith: { provider: string; account: string | null }[] }[]>(cli, ["item", "list", "--search", "figma"]))[0].signInWith, [{ provider: "google", account: "me@gmail.com" }]);
  // GitHub's website tells which provider it is an account for
  const edited = await json<{ signInWith: SI[] }>(cli, ["item", "edit", "Figma", "--sign-in-with-item", "GitHub", "--sign-in-with", "Sign in with Apple".replace("Sign in with ", "")]);
  assert.deepEqual(edited.signInWith.map((m) => [m.provider.id, m.item?.title ?? null]).sort(), [["apple", null], ["github", "GitHub"], ["google", "Google"]]);
  const removed = await json<{ signInWith: SI[] }>(cli, ["item", "edit", "Figma", "--remove-sign-in-with", "apple"]);
  assert.deepEqual(removed.signInWith.map((m) => m.provider.id).sort(), ["github", "google"]);
  assert.equal((await runCli(cli, ["item", "edit", "Figma", "--remove-sign-in-with", "apple"])).code, 4);
  assert.equal((await ok(cli, ["read", "opw://Personal/Figma/sign in with"])).stdout, "google:me@gmail.com\n");
  // templates: strings, objects with an account item, custom providers
  const tpl = { category: "login", title: "Notion", urls: ["https://notion.so"], signInWith: ["microsoft:me@outlook.com", { provider: "google", item: "Google" }, "okta"] };
  const fromTpl = await json<{ signInWith: SI[] }>(cli, ["item", "create", "--template", "-"], { input: JSON.stringify(tpl) });
  assert.deepEqual(fromTpl.signInWith.map((m) => [m.provider.id, m.account, m.item?.title ?? null]), [["microsoft", "me@outlook.com", null], ["google", "me@gmail.com", "Google"], ["okta", null, null]]);
  assert.ok("signInWith" in JSON.parse((await ok(cli, ["item", "template", "get", "login"])).stdout));
  // item JSON round-trips as a template, sign-in methods included
  const asTemplate = (await ok(cli, ["item", "get", "Notion", "--format", "json"])).stdout;
  const copy = await json<{ signInWith: SI[] }>(cli, ["item", "create", "--template", "-", "--title", "Notion copy"], { input: asTemplate });
  assert.deepEqual(copy.signInWith.map((m) => m.provider.id), ["microsoft", "google", "okta"]);
  // what the server holds is what the apps expect (core social-login fields)
  const onServer = Object.values(await serverItems(alice)).find((i) => i.title === "Figma")!;
  const f = onServer.sections[0].fields.find((x) => x.signIn?.provider === "google")!;
  assert.deepEqual([f.type, f.label, f.value, f.ref], ["reference", "sign in with", "Google", google.id]);
  assert.equal((await runCli(cli, ["item", "create", "--category", "login", "--sign-in-with", "not valid!"])).code, 2);
  await ok(cli, ["item", "delete", "Notion copy", "--permanent"]);
});

await step("item list filters: --vault --categories --tags --favorite --search", async () => {
  const titles = async (...a: string[]) => (await json<{ title: string }[]>(cli, ["item", "list", ...a])).map((i) => i.title).sort();
  assert.deepEqual(await titles("--favorite"), ["GitHub"]);
  assert.deepEqual(await titles("--tags", "Dev"), ["GitHub"]);
  assert.ok((await titles("--categories", "login,password")).includes("Router admin"));
  assert.ok((await titles("--vault", "Eng")).every((t) => t.startsWith("T ")));
  assert.equal((await titles("--vault", "Eng")).length, 23);
  assert.deepEqual(await titles("--search", "router admin"), ["Router admin"]);
  assert.match((await ok(cli, ["item", "list", "--vault", "Personal"])).stdout, /ID\s+TITLE\s+VAULT\s+CATEGORY/);
});

await step("item edit: fields, delete a field, title, tags, URLs, history, --generate-password", async () => {
  await ok(cli, ["item", "edit", "GitHub", "username=alice2", "Security.recovery code[delete]", "--tags", "Work", "--url", "https://github.com", "--url", "https://gist.github.com"]);
  const it = await json<{ tags: string[]; urls: { url: string }[]; fields: { label: string; value: string | null }[]; sections: unknown[] }>(cli, ["item", "get", ghId]);
  assert.deepEqual(it.tags, ["Work"]);
  assert.deepEqual(it.urls.map((u) => u.url), ["https://github.com", "https://gist.github.com"]);
  assert.equal(it.fields.find((f) => f.label === "username")!.value, "alice2");
  assert.ok(!it.fields.some((f) => f.label === "recovery code"));
  assert.equal(it.sections.length, 1, "the emptied section is removed");
  await ok(cli, ["item", "edit", "GitHub", "--generate-password=random,40"]);
  const pw = (await ok(cli, ["read", "opw://Personal/GitHub/password"])).stdout.trim();
  assert.equal(pw.length, 40);
  const server = (await serverItems(alice))[ghId];
  assert.equal(server.history.length, 2, "each edit keeps the previous version");
  assert.equal(server.history[1].snapshot.sections[0].fields.find((f) => f.purpose === "PASSWORD")!.value, GH_PASSWORD);
  assert.equal((await runCli(cli, ["item", "edit", "GitHub"])).code, 2, "nothing to change");
});

await step("item delete --archive / restore / delete / --permanent", async () => {
  const has = async (...a: string[]) => (await json<{ title: string }[]>(cli, ["item", "list", ...a])).some((i) => i.title === "Rnd");
  await ok(cli, ["item", "delete", "Rnd", "--archive"]);
  assert.equal(await has(), false);
  assert.equal(await has("--include-archive"), true);
  await ok(cli, ["item", "restore", "Rnd"]);
  assert.equal(await has(), true);
  await ok(cli, ["item", "delete", "Rnd"]);
  assert.equal(await has(), false);
  assert.equal(await has("--include-deleted"), true);
  await ok(cli, ["item", "restore", "Rnd"]);
  await ok(cli, ["item", "delete", "Rnd", "--permanent"]);
  assert.equal(await has("--include-deleted", "--include-archive"), false);
  assert.equal((await runCli(cli, ["item", "get", "Rnd"])).code, 4);
});

await step("item move (attachments re-encrypted, same id) and --copy", async () => {
  await ok(cli, ["item", "move", "All the fields", "--destination-vault", "Eng"]);
  const moved = await json<{ id: string; vault: { name: string } }>(cli, ["item", "get", fieldsItemId]);
  assert.deepEqual([moved.id, moved.vault.name], [fieldsItemId, "Eng"]);
  assert.equal((await ok(cli, ["read", `opw://Eng/${fieldsItemId}/All/doc`, "-n"])).stdout, "attached file contents\n");
  const copied = (await ok(cli, ["item", "move", "GitHub", "--to", "Eng", "--copy"])).stdout.trim();
  assert.notEqual(copied, ghId);
  assert.equal((await ok(cli, ["read", `opw://Eng/${copied}/username`])).stdout.trim(), "alice2");
  const amb = await runCli(cli, ["item", "get", "GitHub"]);
  assert.equal(amb.code, 4, "two items called GitHub: ambiguous");
  assert.match(amb.stderr, /More than one item matches/);
  assert.equal((await json<{ id: string }>(cli, ["item", "get", "GitHub", "--vault", "Eng"])).id, copied);
  await ok(cli, ["item", "edit", copied, "--title", "GitHub (copy)"]);
  assert.equal((await runCli(cli, ["item", "move", "GitHub"])).code, 2, "--destination-vault required");
});

await step("item share: link opens with the key in the fragment; --list; --revoke", async () => {
  const url = (await ok(cli, ["item", "share", "GitHub", "--expires-in", "1d", "--view-once"])).stdout.trim();
  const m = /\/share#([A-Za-z0-9_-]+)$/.exec(url);
  assert.ok(m && url.startsWith(proxy.url), url);
  const share = await deriveShareSecret(m[1]);
  const rec = await new ApiClient({ baseUrl: proxy.url }).openShare(share.id, share.token);
  const snap = await decryptJSON<{ title: string }>(share.key, rec.enc, `share:${share.id}`);
  assert.equal(snap.title, "GitHub");
  assert.equal(rec.oneTime, true);
  const list = await json<{ id: string; url: string | null }[]>(cli, ["item", "share", "GitHub", "--list"]);
  assert.equal(list.length, 1);
  assert.equal(list[0].url, null, "links only with --reveal");
  const shared = await json<{ id: string; url: string; emails: string[] }>(cli, ["item", "share", "GitHub", "--emails", "x@example.com"]);
  assert.deepEqual(shared.emails, ["x@example.com"]);
  await ok(cli, ["item", "share", "GitHub", "--revoke", "all"]);
  assert.equal((await json<unknown[]>(cli, ["item", "share", "GitHub", "--list"])).length, 0);
  assert.equal((await runCli(cli, ["item", "share", "GitHub", "--expires-in", "60d"])).code, 2, "longer than policy allows");
  // revoked links stay in the history, without their secret
  const again = await json<{ id: string; url: string }>(cli, ["item", "share", "GitHub"]);
  const history = await json<{ id: string; status: string; views: number; url: string | null }[]>(cli, ["item", "share", "GitHub", "--history", "--reveal"]);
  assert.deepEqual(history.map((h) => [h.id, h.status, h.views, h.url]), [[again.id, "active", 0, again.url], [shared.id, "deleted", 0, null], [share.id, "deleted", 1, null]]);
  assert.match((await ok(cli, ["item", "share", "GitHub", "--history"])).stdout, /ID\s+STATUS[\s\S]+deleted/);
  const gh = Object.values(await serverItems(alice)).find((i) => i.title === "GitHub")!;
  assert.deepEqual(gh.shares!.map((x) => !!x.key), [true, false, false]);
  await ok(cli, ["item", "share", "GitHub", "--revoke", "all"]);
});

await step("item get: locations and expiry alerts; item list --query: the apps' search filters; ssh-format", async () => {
  const item = newItem("SSH_KEY", alice.personalVaultId, alice.userId);
  item.title = "Office key";
  const soon = new Date(Date.now() + 40 * 864e5).toISOString().slice(0, 10);
  const pkcs8 = generateKeyPairSync("ed25519").privateKey.export({ type: "pkcs8", format: "pem" }) as string;
  item.sections[0].fields.find((f) => f.type === "sshKey")!.value = pkcs8;
  item.sections[0].fields.push({ id: newId(), type: "date", label: "renew by", value: soon, alertDays: 60 });
  item.locations = [{ id: newId(), name: "Office", lat: 48.8584, lng: 2.2945 }];
  const ring = new KeyRing(alice.keys);
  await applySync(ring, await alice.api.sync(), {}, true);
  await alice.api.putItem(item.id, { vaultId: item.vaultId, ...(await encryptItem(ring.vaultKeys.get(alice.personalVaultId)!, item)), baseVersion: 0 });
  const text = (await ok(cli, ["item", "get", "Office key"])).stdout;
  assert.match(text, /Locations\n\s+Office\s+48\.8584, 2\.2945/);
  assert.match(text, /renew by: expires/);
  assert.match(text, /alert 60 days before/);
  const j = await json<{ locations: { name: string; lat: number }[]; expiry: { field: string; status: string }; fields: { label: string; alertDays?: number }[] }>(cli, ["item", "get", "Office key"]);
  assert.deepEqual([j.locations[0].name, j.locations[0].lat, j.expiry.field, j.expiry.status, j.fields.find((f) => f.label === "renew by")!.alertDays], ["Office", 48.8584, "renew by", "soon", 60]);

  const titles = async (query: string) => (await json<{ title: string }[]>(cli, ["item", "list", "--query", query])).map((i) => i.title);
  assert.deepEqual(await titles("=location"), ["Office key"]);
  assert.deepEqual(await titles("=passkey"), ["Passkey site 2"]);
  assert.ok((await titles("=vault:eng")).length > 0 && !(await titles("=vault:eng")).includes("Office key"));

  const ref = "opw://Personal/Office key/private key";
  assert.equal((await ok(cli, ["read", "-n", `${ref}?ssh-format=pkcs8`])).stdout, pkcs8);
  const openssh = (await ok(cli, ["read", "-n", `${ref}?ssh-format=openssh`])).stdout;
  assert.match(openssh, /^-----BEGIN OPENSSH PRIVATE KEY-----/);
  assert.equal(await convertSshKey(openssh, "pkcs8"), pkcs8);
  assert.equal((await runCli(cli, ["read", `${ref}?ssh-format=putty`])).code, 2);
  assert.equal((await runCli(cli, ["read", "opw://Personal/GitHub/password?ssh-format=openssh"])).code, 4);
  await ok(cli, ["item", "delete", "Office key"]);
});

// ───────────────────────────── documents ─────────────────────────────

await step("document create / list / get (binary, -o, stdout) / edit / delete", async () => {
  const bytes = new Uint8Array(nodeRandomBytes(300_000));
  const src = tmpFile("contract.bin", bytes);
  const id = (await ok(cli, ["document", "create", src, "--title", "Contract", "--vault", "Eng", "--tags", "Legal"])).stdout.trim();
  const docs = await json<{ id: string; title: string; file: { name: string; size: number } }[]>(cli, ["document", "list"]);
  assert.ok(docs.some((d) => d.id === id && d.file.name === "contract.bin" && d.file.size === bytes.length));
  const out = path.join(work, "contract.out");
  await ok(cli, ["document", "get", "Contract", "-o", out]);
  assert.deepEqual(new Uint8Array(fs.readFileSync(out)), bytes);
  if (process.platform !== "win32") assert.equal(fs.statSync(out).mode & 0o777, 0o600);
  assert.equal((await runCli(cli, ["document", "get", "Contract", "-o", out])).code, 2, "no overwrite without --force");
  const piped = await runCliBytes(cli, ["document", "get", id]);
  assert.equal(piped.code, 0, piped.stderr);
  assert.deepEqual(new Uint8Array(piped.stdout), bytes);
  await ok(cli, ["document", "edit", "Contract", tmpFile("v2.txt", "version 2\n")]);
  await ok(cli, ["document", "get", "Contract", "-o", out, "--force"]);
  assert.equal(fs.readFileSync(out, "utf8"), "version 2\n");
  const fromStdin = (await ok(cli, ["document", "create", "-", "--file-name", "notes.txt"], { input: "from stdin\n" })).stdout.trim();
  assert.equal((await ok(cli, ["read", `opw://Personal/${fromStdin}/document`])).stdout, "from stdin\n");
  assert.ok((await json<{ id: string }[]>(cli, ["document", "list", "--all"])).some((d) => d.id === fieldsItemId), "--all lists attachments");
  await ok(cli, ["document", "delete", "Contract"]);
  assert.ok(!(await json<{ id: string }[]>(cli, ["document", "list"])).some((d) => d.id === id));
});

// ───────────────────────────── secret references ─────────────────────────────

await step("read: fields, sections, ids, ?attribute=otp, -n, -o, errors", async () => {
  assert.equal((await ok(cli, ["read", "opw://Personal/GitHub/username"])).stdout, "alice2\n");
  assert.equal((await ok(cli, ["read", "-n", `opw://${alice.personalVaultId}/${ghId}/username`])).stdout, "alice2");
  assert.equal((await ok(cli, ["read", "opw://Eng/All the fields/All/tel"])).stdout, "+1 555 0100\n");
  assert.equal((await ok(cli, ["read", "opw://Personal/GitHub/notesPlain"])).stdout, "\n");
  const p = parseOtp(OTP_URI)!;
  const codes = await Promise.all([-30_000, 0, 30_000].map(async (d) => (await totp(p, Date.now() + d)).code));
  assert.ok(codes.includes((await ok(cli, ["read", "opw://Personal/GitHub/one-time password?attribute=otp"])).stdout.trim()));
  assert.equal((await ok(cli, ["read", "opw://Personal/GitHub/password?attribute=type"])).stdout, "concealed\n");
  const out = path.join(work, "secret.txt");
  await ok(cli, ["read", "opw://Personal/GitHub/username", "-o", out]);
  assert.equal(fs.readFileSync(out, "utf8"), "alice2");
  assert.equal((await runCli(cli, ["read", "opw://Personal/GitHub/nope"])).code, 4);
  assert.equal((await runCli(cli, ["read", "opw://Personal/GitHub"])).code, 2);
  assert.equal((await runCli(cli, ["read", "op://x/y/z"])).code, 2);
  assert.match((await ok(cli, ["read", "opw://$V/GitHub/username"], { env: { V: "Personal" } })).stdout, /alice2/);
});

await step("inject: {{ opw://… }} templates, env vars in references, -o with 0600", async () => {
  const tpl = "user: {{ opw://Personal/GitHub/username }}\npass: {{opw://${VAULT}/GitHub/password}}\nport: {{ opw://Eng/All the fields/All/text }}\nplain: {{ not a ref }}\n";
  const pw = (await ok(cli, ["read", "opw://Personal/GitHub/password"])).stdout.trim();
  const res = await ok(cli, ["inject"], { input: tpl, env: { VAULT: "Personal" } });
  assert.equal(res.stdout, `user: alice2\npass: ${pw}\nport: plain\nplain: {{ not a ref }}\n`);
  const inFile = tmpFile("config.tpl", tpl);
  const outFile = path.join(work, "config.yml");
  await ok(cli, ["inject", "-i", inFile, "-o", outFile], { env: { VAULT: "Personal" } });
  assert.equal(fs.readFileSync(outFile, "utf8"), res.stdout);
  if (process.platform !== "win32") assert.equal(fs.statSync(outFile).mode & 0o777, 0o600);
  assert.equal((await runCli(cli, ["inject", "-i", inFile, "-o", outFile], { env: { VAULT: "Personal" } })).code, 2);
  const missing = await runCli(cli, ["inject"], { input: "{{ opw://Personal/GitHub/nope }}" });
  assert.equal(missing.code, 4);
  assert.ok(!missing.stderr.includes(pw));
  assert.equal((await runCli(cli, ["inject"], { input: "{{ opw://$UNSET_VAR/x/y }}" })).code, 2);
});

await step("run: env files and environment references, masking, exit codes", async () => {
  const pw = (await ok(cli, ["read", "opw://Personal/GitHub/password"])).stdout.trim();
  const envFile = tmpFile(".env", `# test\nDB_USER=opw://Personal/GitHub/username\nDB_PASSWORD="opw://Personal/GitHub/password"\nURL=postgres://{{ opw://Personal/GitHub/username }}@db/app\nPLAIN=hello # comment\n`);
  const node = process.execPath;
  const script = "console.log(process.env.DB_USER, process.env.DB_PASSWORD, process.env.URL, process.env.PLAIN, process.env.FROM_ENV); console.error('err:' + process.env.DB_PASSWORD)";
  const masked = await ok(cli, ["run", "--env-file", envFile, "--", node, "-e", script], { env: { FROM_ENV: "opw://Personal/GitHub/username" } });
  assert.equal(masked.stdout, "<concealed by OpenPassword> <concealed by OpenPassword> postgres://<concealed by OpenPassword>@db/app hello <concealed by OpenPassword>\n");
  assert.ok(masked.stderr.includes("err:<concealed by OpenPassword>"));
  assert.ok(!masked.stdout.includes(pw) && !masked.stderr.includes(pw));
  const clear = await ok(cli, ["run", "--env-file", envFile, "--no-masking", "--", node, "-e", script], { env: { FROM_ENV: "plain" } });
  assert.equal(clear.stdout, `alice2 ${pw} postgres://alice2@db/app hello plain\n`);
  assert.equal((await runCli(cli, ["run", "--", node, "-e", "process.exit(7)"])).code, 7);
  assert.equal((await runCli(cli, ["run", "--", "definitely-not-a-command-opw"])).code, 127);
  assert.equal((await runCli(cli, ["run", "--", node, "-e", "process.stdout.write(process.env.X)"], { env: { X: "opw://Personal/GitHub/nope" } })).code, 4);
});

await step("shell plugins: init (item, --create, --map, --directory), run fake CLIs, inspect, clear, aliases", async () => {
  // fake tools that print the environment they were started with
  const bin = path.join(work, "fakebin");
  fs.mkdirSync(bin, { recursive: true });
  const fake = path.join(bin, "fake-tool.cjs");
  fs.writeFileSync(fake, `#!/usr/bin/env node
const env = Object.fromEntries(Object.entries(process.env).filter(([k]) => /^(GH_|AWS_|PG|STRIPE_|ANTHROPIC_|ARGOCD_|OPENPASSWORD_)/.test(k)));
console.log(JSON.stringify({ cmd: require("path").basename(process.argv[1]), args: process.argv.slice(2), env }));
process.exit(Number(process.env.FAKE_EXIT || 0));
`, { mode: 0o755 });
  for (const name of ["gh", "aws", "psql", "stripe", "argocd"]) fs.symlinkSync(fake, path.join(bin, name));
  const p: Runner = { command: CLI, env: { ...cli.env, PATH: `${bin}${path.delimiter}${cli.env.PATH}` } };
  type Out = { cmd: string; args: string[]; env: Record<string, string> };
  const runTool = async (args: string[], cwd?: string) => JSON.parse((await ok(p, ["plugin", "run", "--", ...args], { cwd })).stdout) as Out;

  const list = await json<{ id: string; configured: string | null }[]>(p, ["plugin", "list"]);
  assert.ok(list.length >= 20);
  for (const id of ["gh", "aws", "psql", "stripe", "openai", "anthropic", "heroku", "doctl", "hcloud", "vercel", "npm", "yarn", "glab", "gcloud"]) assert.ok(list.some((x) => x.id === id), id);

  await ok(p, ["item", "create", "--category", "api-credential", "--title", "GitHub token", "credential=ghp_global"]);
  const init = await json<{ vars: { env: string; label: string }[] }>(p, ["plugin", "init", "gh", "--item", "GitHub token"]);
  assert.deepEqual(init.vars.map((v) => [v.env, v.label]), [["GH_TOKEN", "credential"]]);
  const gh = await runTool(["gh", "repo", "list", "--limit", "5"]);
  assert.deepEqual([gh.cmd, gh.args, gh.env.GH_TOKEN], ["gh", ["repo", "list", "--limit", "5"], "ghp_global"]);
  assert.ok(!Object.keys(gh.env).some((k) => k.startsWith("OPENPASSWORD_SESSION_") || k === "OPENPASSWORD_SERVICE_ACCOUNT_TOKEN"), "the tool doesn't get the opw session");

  // a token only goes to the server it's saved for
  await ok(p, ["item", "create", "--category", "api-credential", "--title", "Argo", "credential=argo-token", "hostname=argo.example.com"]);
  await ok(p, ["plugin", "init", "argocd", "--item", "Argo"]);
  const argo = await runTool(["argocd", "app", "list"]);
  assert.deepEqual([argo.env.ARGOCD_AUTH_TOKEN, argo.env.ARGOCD_SERVER], ["argo-token", "argo.example.com"]);
  const away = await ok(p, ["plugin", "run", "--", "argocd", "app", "list", "--server", "other.example.com"]);
  assert.equal((JSON.parse(away.stdout) as Out).env.ARGOCD_AUTH_TOKEN, undefined);
  assert.match(away.stderr, /without the credentials in "Argo"/);

  // a directory scope wins inside that directory
  const proj = path.join(work, "project");
  fs.mkdirSync(path.join(proj, "sub"), { recursive: true });
  await ok(p, ["item", "create", "--category", "api-credential", "--title", "GitHub work token", "credential=ghp_work"]);
  await ok(p, ["plugin", "init", "gh", "--item", "GitHub work token", `--directory=${proj}`]);
  assert.equal((await runTool(["gh"], path.join(proj, "sub"))).env.GH_TOKEN, "ghp_work");
  assert.equal((await runTool(["gh"], work)).env.GH_TOKEN, "ghp_global");

  // a new item from prompts (piped here), several variables, an optional one left empty
  const aws = await json<{ itemId: string; vars: { env: string }[] }>(p, ["plugin", "init", "aws", "--create", "--vault", "Eng", "--title", "AWS deploy"], { input: lines("AKIAEXAMPLE", "aws-secret-value", "", "eu-west-1") });
  assert.deepEqual(aws.vars.map((v) => v.env), ["AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_DEFAULT_REGION"]);
  const awsOut = await runTool(["aws", "s3", "ls"]);
  assert.deepEqual([awsOut.env.AWS_ACCESS_KEY_ID, awsOut.env.AWS_SECRET_ACCESS_KEY, awsOut.env.AWS_DEFAULT_REGION, awsOut.env.AWS_SESSION_TOKEN], ["AKIAEXAMPLE", "aws-secret-value", "eu-west-1", undefined]);
  assert.equal((await ok(p, ["read", "opw://Eng/AWS deploy/credential"])).stdout, "aws-secret-value\n", "the secret is stored concealed in the new item");

  // a Database item for psql
  await ok(p, ["item", "create", "--category", "database", "--vault", "Eng", "--title", "Prod DB", "server=db.internal", "port=5432", "database=app", "username=app", "password=pg-secret"]);
  await ok(p, ["plugin", "init", "psql", "--item", "Prod DB"]);
  const pg = await runTool(["psql", "-c", "select 1"]);
  assert.deepEqual([pg.env.PGHOST, pg.env.PGPORT, pg.env.PGDATABASE, pg.env.PGUSER, pg.env.PGPASSWORD], ["db.internal", "5432", "app", "app", "pg-secret"]);

  // --map picks a field the labels wouldn't
  await ok(p, ["item", "create", "--category", "login", "--vault", "Eng", "--title", "Stripe dashboard", "username=x", "password=not-the-key", "Keys.restricted key[password]=rk_live_1"]);
  await ok(p, ["plugin", "init", "stripe", "--item", "Stripe dashboard", "--map", "STRIPE_API_KEY=Keys.restricted key"]);
  assert.equal((await runTool(["stripe", "customers", "list"])).env.STRIPE_API_KEY, "rk_live_1");

  // --plugin for any command; exit codes pass through
  await ok(p, ["item", "create", "--category", "api-credential", "--title", "Anthropic", "credential=sk-ant-1"]);
  await ok(p, ["plugin", "init", "anthropic", "--item", "Anthropic"]);
  assert.equal(JSON.parse((await ok(p, ["plugin", "run", "--plugin", "anthropic", "--", "gh"])).stdout).env.ANTHROPIC_API_KEY, "sk-ant-1");
  assert.equal((await runCli(p, ["plugin", "run", "--", "gh"], { env: { FAKE_EXIT: "3" } })).code, 3);

  // errors
  assert.equal((await runCli(p, ["plugin", "run", "--", "heroku", "apps"])).code, 2, "not set up");
  assert.equal((await runCli(p, ["plugin", "init", "nope"])).code, 2);
  assert.equal((await runCli(p, ["plugin", "init", "gh", "--item", "Figma"])).code, 2, "no field for GH_TOKEN");
  assert.equal((await runCli(p, ["plugin", "init", "gh", "--item", "GitHub token", "--map", "AWS_REGION=x"])).code, 2);
  assert.equal((await runCli(p, ["plugin", "init", "gh"])).code, 2, "needs --item or --create when not interactive");

  // inspect: which item and fields, no secret values
  const insp = await ok(p, ["plugin", "inspect", "gh", "--format", "json"]);
  const entries = JSON.parse(insp.stdout) as { scope: string; item: { title: string }; variables: { name: string; status: string }[] }[];
  assert.deepEqual(entries.map((e) => [e.scope, e.item.title, e.variables[0].status]).sort(), [["directory", "GitHub work token", "ok"], ["global", "GitHub token", "ok"]]);
  assert.ok(!insp.stdout.includes("ghp_"));
  assert.match((await ok(p, ["plugin", "inspect"])).stdout, /PGPASSWORD\s+← password/);

  // aliases for the configured tools; no secrets in the plugin files
  const sh = fs.readFileSync(path.join(work, "config", "plugins.sh"), "utf8");
  for (const t of ["gh", "aws", "psql", "stripe"]) assert.match(sh, new RegExp(`^alias ${t}='.* plugin run -- ${t}'$`, "m"));
  assert.equal(spawnSync("bash", ["-n", path.join(work, "config", "plugins.sh")]).status, 0);
  for (const f of ["plugins.json", "plugins.sh", "plugins.fish"]) {
    const text = fs.readFileSync(path.join(work, "config", f), "utf8");
    for (const secret of ["ghp_", "aws-secret-value", "pg-secret", "rk_live_1", "sk-ant-1"]) assert.ok(!text.includes(secret), `${f} has no secrets`);
  }
  // an alias really works: bash with the generated file
  const viaAlias = spawnSync("bash", ["-c", `shopt -s expand_aliases; source "${path.join(work, "config", "plugins.sh")}"\ngh auth status`], { env: { ...p.env }, cwd: work });
  assert.equal(JSON.parse(String(viaAlias.stdout)).env.GH_TOKEN, "ghp_global", String(viaAlias.stderr));

  // clear
  await ok(p, ["plugin", "clear", "gh", `--directory=${proj}`]);
  assert.equal((await runTool(["gh"], proj)).env.GH_TOKEN, "ghp_global");
  assert.equal((await runCli(p, ["plugin", "clear", "gh", `--directory=${proj}`])).code, 4);
  await ok(p, ["plugin", "clear", "gh", "--all"]);
  assert.equal((await runCli(p, ["plugin", "run", "--", "gh"])).code, 2);
  assert.doesNotMatch(fs.readFileSync(path.join(work, "config", "plugins.sh"), "utf8"), /alias gh=/);
});

await step("connect: access tokens, REST endpoints (scoped reads, writes), revoke, loopback only", async () => {
  const ro = (await ok(cli, ["connect", "token", "create", "--name", "ci-read", "--vault", "Eng"])).stdout.trim();
  const rw = (await json<{ token: string; write: boolean }>(cli, ["connect", "token", "create", "--name", "ci-write", "--vault", "Eng", "--write", "--expires-in", "1d"])).token;
  assert.match(ro, /^opwc_[A-Za-z0-9_-]{43}$/);
  const stored = fs.readFileSync(path.join(configDir, "connect.json"), "utf8");
  assert.ok(!stored.includes(ro) && !stored.includes(rw), "only hashes are stored");
  assert.equal((await json<unknown[]>(cli, ["connect", "token", "list"])).length, 2);
  assert.equal((await runCli(cli, ["connect", "serve", "--host", "0.0.0.0"])).code, 2, "loopback only without --allow-remote");

  const child = spawn(CLI[0], [...CLI.slice(1), "connect", "serve", "--port", "0", "--cache-ttl", "0s"], { env: cli.env, stdio: ["ignore", "pipe", "pipe"] });
  let log = "";
  child.stderr.setEncoding("utf8").on("data", (d) => (log += d));
  const base = await new Promise<string>((resolve, reject) => {
    let buf = "";
    child.stdout.setEncoding("utf8").on("data", (d) => {
      buf += d;
      const m = /^(http:\/\/\S+)$/m.exec(buf);
      if (m) resolve(m[1]);
    });
    child.on("close", (c) => reject(new Error(`connect serve exited ${c}: ${log}`)));
  });
  const req = async (method: string, p: string, token?: string, body?: unknown) => {
    const r = await fetch(base + p, { method, headers: { ...(token ? { authorization: `Bearer ${token}` } : {}), ...(body ? { "content-type": "application/json" } : {}) }, body: body ? JSON.stringify(body) : undefined });
    return { status: r.status, body: r.status === 204 ? null : ((await r.json()) as Record<string, unknown> & { error?: { code: string } }) };
  };
  try {
    const health = await req("GET", "/v1/health");
    assert.equal(health.status, 200);
    assert.deepEqual(Object.keys(health.body!).sort(), ["offline", "status"], "health says nothing about the account");
    assert.equal((await req("GET", "/v1/vaults")).status, 401);
    assert.equal((await req("GET", "/v1/vaults", "opwc_" + "x".repeat(43))).status, 401);
    const vaults = (await req("GET", "/v1/vaults", ro)).body as unknown as { name: string }[];
    assert.deepEqual(vaults.map((v) => v.name), ["Eng"], "scoped to its vaults");
    const one = await req("GET", "/v1/secrets?ref=" + encodeURIComponent("opw://Eng/All the fields/All/text"), ro);
    assert.deepEqual([one.status, one.body!.value], [200, "plain"]);
    assert.equal((await req("GET", "/v1/secrets?ref=" + encodeURIComponent("opw://Personal/GitHub/username"), ro)).status, 403);
    const many = await req("POST", "/v1/secrets", ro, { references: { MAIL: "opw://Eng/All the fields/All/mail", SECRET: "opw://Eng/All the fields/All/secret" } });
    assert.deepEqual(many.body!.values, { MAIL: "a@b.co", SECRET: "s3cret" });
    const list = (await req("GET", "/v1/items?vault=Eng&category=secure-note", ro)).body as unknown as { title: string }[];
    assert.ok(list.some((i) => i.title === "All the fields"));
    const every = (await req("GET", "/v1/items", ro)).body as unknown as { vault: { name: string } }[];
    assert.deepEqual([...new Set(every.map((i) => i.vault.name))], ["Eng"], "items of the token's vaults only");
    assert.equal((await req("GET", "/v1/items?vault=Personal", ro)).status, 403);
    assert.equal((await req("GET", "/v1/items/GitHub", ro)).status, 404, "items outside its vaults don't exist for it");
    const item = (await req("GET", "/v1/items/" + encodeURIComponent("All the fields") + "?vault=Eng", ro)).body as { fields: { label: string; value: string }[] };
    assert.equal(item.fields.find((f) => f.label === "secret")!.value, "s3cret", "item JSON includes values (the token is the permission)");
    assert.equal((await req("POST", "/v1/items", ro, { vault: "Eng", title: "x" })).body!.error!.code, "read_only");
    assert.equal((await req("POST", "/v1/items", rw, { title: "x" })).status, 400, "a new item needs a vault");
    assert.equal((await req("POST", "/v1/items", rw, { vault: "Personal", title: "x" })).status, 403);
    const created = await req("POST", "/v1/items", rw, { vault: "Eng", category: "api-credential", title: "From connect", fields: [{ label: "credential", value: "connect-value-one" }] });
    assert.equal(created.status, 201);
    assert.equal((await ok(cli, ["read", "opw://Eng/From connect/credential"])).stdout, "connect-value-one\n");
    const patched = await req("PATCH", "/v1/items/" + (created.body as unknown as { id: string }).id, rw, { fields: [{ label: "credential", value: "connect-value-two" }], tags: ["ci"] });
    assert.deepEqual([patched.status, (patched.body as { tags: string[] }).tags], [200, ["ci"]]);
    assert.equal((await ok(cli, ["read", "opw://Eng/From connect/credential"])).stdout, "connect-value-two\n");
    assert.equal((await req("DELETE", "/v1/items/" + encodeURIComponent("From connect"), rw)).status, 204);
    assert.equal((await req("GET", "/v1/items/nope", ro)).status, 404);
    assert.equal((await req("GET", "/v1/secrets?ref=bad", ro)).status, 400);
    assert.equal((await req("GET", "/v1/nope", ro)).status, 404);
    await ok(cli, ["connect", "token", "revoke", "ci-read"]);
    assert.equal((await req("GET", "/v1/vaults", ro)).status, 401, "revoking is immediate");
    assert.match(log, /GET \/v1\/secrets 200/);
    for (const secret of ["s3cret", "a@b.co", "connect-value-one", "connect-value-two", ro, rw]) assert.ok(!log.includes(secret), `the request log has no secrets:\n${log}`);
  } finally {
    child.kill("SIGTERM");
  }
  assert.equal(await new Promise((r) => child.on("close", r)), 0);
  await ok(cli, ["connect", "token", "revoke", "ci-write"]);
});

// ───────────────────────────── utilities ─────────────────────────────

await step("generate (random, memorable, PIN, --count, JSON)", async () => {
  assert.match((await ok(cli, ["generate"])).stdout, /^\S{20}\n$/);
  assert.match((await ok(cli, ["generate", "--length", "32", "--no-symbols"])).stdout, /^[A-Za-z0-9]{32}\n$/);
  assert.match((await ok(cli, ["generate", "--memorable", "--words", "5", "--separator", "space"])).stdout, /^\S+( \S+){4}\n$/);
  assert.match((await ok(cli, ["generate", "--pin", "--length", "8"])).stdout, /^\d{8}\n$/);
  assert.equal((await ok(cli, ["generate", "--count", "3", "--recipe", "pin,4"])).stdout.trim().split("\n").length, 3);
  const g = await json<{ password: string; strength: string; entropyBits: number }>(cli, ["generate", "--recipe", "memorable,6"]);
  assert.ok(g.entropyBits > 60 && g.password.split("-").length === 6);
  assert.equal((await runCli(cli, ["generate", "--length", "4"])).code, 2);
});

await step("watchtower: weak, reused, unsecured, 2FA missing", async () => {
  await ok(cli, ["item", "create", "--category", "login", "--title", "Weak 1", "--url", "http://intranet.example.com", "password[password]=password1"]);
  await ok(cli, ["item", "create", "--category", "login", "--title", "Weak 2", "--url", "https://dropbox.com", "password[password]=password1"]);
  const w = await json<{ score: number; alerts: Record<string, { title: string }[]> }>(cli, ["watchtower", "--vault", "Personal"]);
  const t = (k: string) => w.alerts[k].map((i) => i.title).sort();
  assert.deepEqual(t("weak"), ["Weak 1", "Weak 2"]);
  assert.deepEqual(t("reused"), ["Weak 1", "Weak 2"]);
  assert.deepEqual(t("unsecured"), ["Weak 1"]);
  assert.ok(t("2fa-missing").includes("Weak 2"));
  assert.ok(w.score > 0 && w.score < 1000);
  assert.match((await ok(cli, ["watchtower", "--only", "weak", "--vault", "Personal"])).stdout, /Weak Passwords \(2\)/);
});

await step("sync, sync --full, completion (bash/zsh/fish), version, help, usage errors", async () => {
  assert.match((await ok(cli, ["sync"])).stderr, /Synced 2 vaults/);
  const full = await json<{ status: string; vaults: number }>(cli, ["sync", "--full"]);
  assert.deepEqual([full.status, full.vaults], ["ok", 2]);
  for (const sh of ["bash", "zsh", "fish"]) {
    const script = (await ok(cli, ["completion", sh])).stdout;
    assert.match(script, /item/);
    const bin = spawnSync("which", [sh]).stdout?.toString().trim();
    if (bin) {
      const f = tmpFile(`completion.${sh}`, script);
      const check = spawnSync(bin, sh === "fish" ? ["--no-execute", f] : ["-n", f]);
      assert.equal(check.status, 0, `${sh} -n: ${check.stderr}`);
    }
  }
  const bashFile = tmpFile("complete-test.bash", (await ok(cli, ["completion", "bash"])).stdout + '\nCOMP_WORDS=(opw item ge); COMP_CWORD=2; _opw; echo "${COMPREPLY[@]}"\nCOMP_WORDS=(opw item create --category lo); COMP_CWORD=4; _opw; echo "${COMPREPLY[@]}"\n');
  const comp = spawnSync("bash", [bashFile]);
  assert.equal(String(comp.stdout), "get\nlogin\n");
  assert.match((await ok(cli, ["--version"])).stdout, /^\d+\.\d+\.\d+/);
  assert.match((await ok(cli, ["version"])).stdout, /^\d+\.\d+\.\d+/);
  assert.match((await ok(cli, ["help", "item", "get"])).stdout, /--reveal/);
  assert.match((await ok(cli, ["item", "share", "--help"])).stdout, /--expires-in/);
  const typo = await runCli(cli, ["itme", "list"]);
  assert.equal(typo.code, 2);
  assert.match(typo.stderr, /Did you mean "opw item"/);
  assert.equal((await runCli(cli, ["item", "list", "--bogus"])).code, 2);
  assert.equal((await runCli(cli, ["item", "get"])).code, 2);
  const jerr = await runCli(cli, ["item", "get", "nope", "--format", "json"]);
  assert.equal(JSON.parse(jerr.stderr).error.message.includes("nope"), true);
});

// ───────────────────────────── offline ─────────────────────────────

await step("offline: reads use the encrypted offline copy; changes fail with exit 5", async () => {
  await proxy.stop();
  const list = await ok(cli, ["item", "list"]);
  assert.match(list.stdout, /GitHub/);
  assert.match(list.stderr, /offline copy/);
  assert.equal((await ok(cli, ["read", "opw://Personal/GitHub/username"])).stdout, "alice2\n");
  assert.equal((await json<{ offline: boolean }>(cli, ["whoami"])).offline, true);
  const create = await runCli(cli, ["item", "create", "--category", "login", "--title", "Offline"]);
  assert.equal(create.code, 5);
  assert.match(create.stderr, /Nothing was saved/);
  assert.equal((await runCli(cli, ["item", "edit", "GitHub", "username=x"])).code, 5);
  assert.equal((await runCli(cli, ["document", "get", fieldsItemId, "--file-name", "attachment.txt"])).code, 5, "attachments need the server");
  await proxy.start();
  assert.equal((await json<{ offline: boolean }>(cli, ["whoami"])).offline, false);
  const viaFlag = await ok(cli, ["item", "get", "GitHub", "--fields", "username", "--offline"]);
  assert.equal(viaFlag.stdout, "alice2\n");
  assert.equal((await runCli(cli, ["item", "create", "--category", "login", "--title", "x", "--offline"])).code, 5);
});

await step("idle timeout: session expires; signin again needs only the password (server session reused, no 2FA)", async () => {
  setSession(cli, (await ok(cli, ["signin", "--force", "--idle-timeout", "2s"], { input: lines(alice.password) })).stdout);
  await ok(cli, ["whoami"]);
  await new Promise((r) => setTimeout(r, 2600));
  const expired = await runCli(cli, ["item", "list"]);
  assert.equal(expired.code, 3);
  assert.match(expired.stderr, /expired/);
  assert.equal((await json<{ status: string }[]>(cli, ["account", "list"]))[0].status, "locked");
  setSession(cli, (await ok(cli, ["signin"], { input: lines(alice.password) })).stdout);
  assert.match((await ok(cli, ["item", "get", "GitHub", "--fields", "username"])).stdout, /alice2/);
});

await step("offline signin: expired session + server down → unlock the offline copy (read-only), reconnect later", async () => {
  setSession(cli, (await ok(cli, ["signin", "--force", "--idle-timeout", "1s"], { input: lines(alice.password) })).stdout);
  await new Promise((r) => setTimeout(r, 1500));
  await proxy.stop();
  assert.equal((await runCli(cli, ["signin"], { input: lines("wrong password") })).code, 3);
  const res = await ok(cli, ["signin"], { input: lines(alice.password) });
  setSession(cli, res.stdout);
  assert.match(res.stderr, /offline/);
  assert.match((await ok(cli, ["item", "get", "GitHub", "--fields", "username"])).stdout, /alice2/);
  await proxy.start();
  const write = await runCli(cli, ["item", "edit", "GitHub", "--notes", "x"]);
  assert.equal(write.code, 5, "an offline session stays read-only");
  assert.match(write.stderr, /sign/i);
  setSession(cli, (await ok(cli, ["signin"], { input: lines(alice.password) })).stdout);
  await ok(cli, ["item", "edit", "GitHub", "--notes", "back online"]);
  assert.equal((await ok(cli, ["read", "opw://Personal/GitHub/notesPlain"])).stdout, "back online\n");
});

// ───────────────────────────── other ways to sign in ─────────────────────────────

await step("signin --setup-code (pasted) and with a recovery code", async () => {
  const code = encodeSetupCode({ server: proxy.url, email: alice.email, secretKey: alice.secretKey });
  const second: Runner = { command: CLI, env: newEnv("config-setup") };
  const res = await ok(second, ["signin", "--setup-code"], { input: lines(code, alice.password, await otp.next()) });
  setSession(second, res.stdout);
  assert.equal((await ok(second, ["read", "opw://Personal/GitHub/username"])).stdout, "alice2\n");
  const third: Runner = { command: CLI, env: { ...newEnv("config-recovery"), OPENPASSWORD_SETUP_CODE: code, OPENPASSWORD_PASSWORD: alice.password } };
  setSession(third, (await ok(third, ["signin"], { input: lines(recoveryCodes[0]) })).stdout);
  await ok(third, ["whoami"]);
  // the setup code can also be pasted at the server prompt
  const fourth: Runner = { command: CLI, env: newEnv("config-paste") };
  const r4 = await runCli(fourth, ["signin"], { input: lines(code, alice.password, recoveryCodes[0]) });
  assert.equal(r4.code, 3, "a used recovery code is refused");
});

let bob: TestAccount;
await step("several accounts: account add, --account, OPENPASSWORD_ACCOUNT, account forget", async () => {
  bob = await createAccount(proxy.url, DATA, `cli-bob-${run}@example.com`, "bob's long password 123", "individual");
  await bob.api.updatePolicies({ autoLockMinutes: 1440 });
  const res = await ok(cli, ["account", "add", "--shorthand", "bob"], { input: lines(proxy.url, bob.email, bob.secretKey, bob.password) });
  setSession(cli, res.stdout);
  SESSION_VAR = Object.keys(cli.env).find((k) => k.startsWith("OPENPASSWORD_SESSION_") && k !== "OPENPASSWORD_SESSION_bob")!;
  const accts = await json<{ shorthand: string; status: string }[]>(cli, ["account", "list"]);
  assert.deepEqual(accts.map((a) => [a.shorthand, a.status]).sort(), [["bob", "signed in"], [SESSION_VAR.slice("OPENPASSWORD_SESSION_".length), "signed in"]].sort());
  assert.equal((await json<{ email: string }>(cli, ["whoami"])).email, bob.email, "the latest sign-in is the default");
  assert.equal((await json<{ email: string }>(cli, ["whoami", "--account", alice.email])).email, alice.email);
  assert.equal((await json<{ email: string }>(cli, ["whoami"], { env: { OPENPASSWORD_ACCOUNT: SESSION_VAR.slice("OPENPASSWORD_SESSION_".length) } })).email, alice.email);
  assert.equal((await runCli(cli, ["item", "get", "GitHub", "--account", "bob"])).code, 4, "bob has his own items");
  assert.equal((await runCli(cli, ["whoami", "--account", "nobody"])).code, 3);
  await ok(cli, ["account", "forget", "bob"]);
  assert.deepEqual((await json<{ shorthand: string }[]>(cli, ["account", "list"])).map((a) => a.shorthand), [SESSION_VAR.slice("OPENPASSWORD_SESSION_".length)]);
});

// ───────────────────────────── service accounts ─────────────────────────────

await step("service account token: read, run, inject, write — without any sign-in or config", async () => {
  const email = `svc-ci-${run}@service.openpassword.local`;
  const secretKey = generateSecretKey();
  const password = toB64Url(randomBytes(30));
  const m = await createAccountMaterial(email, password, secretKey);
  const sa = await alice.api.createServiceAccount({ name: "CI", email, salt: m.salt, iterations: m.iterations, verifier: m.verifier, keyset: m.keyset });
  // grant Eng (edit) the way the admin console does: wrap the vault key to the service account's public key
  const ring = new KeyRing(alice.keys);
  await applySync(ring, await alice.api.sync(), {}, true);
  await alice.api.grantVault(engId, { userId: sa.id, permission: "edit", encVaultKey: await wrapVaultKey(ring.vaultKeys.get(engId)!, await importPublicKey(m.keyset.publicKey)) });
  const token = "opw_sa_" + toB64Url(utf8(JSON.stringify({ v: 1, url: proxy.url, email, secretKey, password })));
  const svc: Runner = { command: CLI, env: { ...newEnv("config-svc"), OPENPASSWORD_SERVICE_ACCOUNT_TOKEN: token } };
  const who = await json<{ kind: string; email: string }>(svc, ["whoami"]);
  assert.deepEqual([who.kind, who.email], ["service", email]);
  const vaults = await json<{ name: string }[]>(svc, ["vault", "list"]);
  assert.deepEqual(vaults.map((v) => v.name), ["Eng"]);
  assert.equal((await ok(svc, ["read", "opw://Eng/All the fields/All/text"])).stdout, "plain\n");
  // many commands in a row: the cached session avoids the sign-in rate limit
  for (let i = 0; i < 12; i++) assert.equal((await ok(svc, ["read", "-n", "opw://Eng/All the fields/All/mail"])).stdout, "a@b.co");
  const r = await ok(svc, ["run", "--no-masking", "--", process.execPath, "-e", "process.stdout.write(process.env.S)"], { env: { S: "opw://Eng/All the fields/All/secret" } });
  assert.equal(r.stdout, "s3cret");
  assert.equal((await ok(svc, ["inject"], { input: "{{ opw://Eng/All the fields/All/tel }}" })).stdout, "+1 555 0100");
  await ok(svc, ["item", "create", "--category", "api-credential", "--vault", "Eng", "--title", "From CI", "credential=ci-token-1"]);
  assert.equal((await ok(cli, ["read", "opw://Eng/From CI/credential"])).stdout, "ci-token-1\n");
  assert.equal((await runCli(svc, ["read", "opw://Personal/GitHub/username"])).code, 4, "no access to Personal");
  const cache = path.join(work, "config-svc", "sa-cache");
  assert.equal(fs.readdirSync(cache).length, 1);
  assert.ok(!fs.readFileSync(path.join(cache, fs.readdirSync(cache)[0]), "utf8").includes(password));
  await ok(svc, ["signout"]);
  assert.equal(fs.readdirSync(cache).length, 0);

  // opw connect for a service account: the token allows writing, the account may only view. The address in the
  // account token doesn't resolve from here, as inside a container; OPENPASSWORD_SERVER says where the server is.
  await alice.api.grantVault(engId, { userId: sa.id, permission: "view", encVaultKey: await wrapVaultKey(ring.vaultKeys.get(engId)!, await importPublicKey(m.keyset.publicKey)) });
  const elsewhere = "opw_sa_" + toB64Url(utf8(JSON.stringify({ v: 1, url: "http://nowhere.invalid", email, secretKey, password })));
  const env = { ...svc.env, OPENPASSWORD_SERVICE_ACCOUNT_TOKEN: elsewhere, OPENPASSWORD_SERVER: proxy.url };
  const access = (await ok({ command: CLI, env }, ["connect", "token", "create", "--name", "writer", "--write"])).stdout.trim();
  const server = spawn(CLI[0], [...CLI.slice(1), "connect", "serve", "--port", "0"], { env, stdio: ["ignore", "pipe", "ignore"] });
  try {
    const base = await new Promise<string>((resolve, reject) => {
      server.stdout.setEncoding("utf8").once("data", (d: string) => resolve(d.trim()));
      server.once("close", (c) => reject(new Error(`connect serve exited ${c}`)));
    });
    const headers = { authorization: `Bearer ${access}`, "content-type": "application/json" };
    const list = await fetch(`${base}/v1/items`, { headers });
    assert.equal(list.status, 200);
    const refused = await fetch(`${base}/v1/items`, { method: "POST", headers, body: JSON.stringify({ vault: "Eng", title: "nope" }) });
    assert.deepEqual([refused.status, ((await refused.json()) as { error: { code: string } }).error.code], [403, "forbidden"], "the account can only view");
  } finally {
    server.kill("SIGTERM");
  }
  const bad = await runCli({ command: CLI, env: { ...newEnv("config-svc2"), OPENPASSWORD_SERVICE_ACCOUNT_TOKEN: "opw_sa_garbage" } }, ["item", "list"]);
  assert.equal(bad.code, 3);
});

if (WITH_KEYCHAIN) {
  await step("signin --keychain: the session lives in the OS keychain (no environment variable)", async () => {
    const kc: Runner = { command: CLI, env: { ...newEnv("config-keychain"), OPENPASSWORD_KEYCHAIN: "1", HOME: os.homedir() } }; // the real HOME: `security` finds the login keychain through it
    await ok(kc, ["signin", "--keychain", "--server", proxy.url, "--email", bob.email], { input: lines(bob.secretKey, bob.password) });
    assert.equal((await json<{ email: string; session: string }>(kc, ["whoami"])).session, "keychain");
    const cfg = JSON.parse(fs.readFileSync(path.join(work, "config-keychain", "config.json"), "utf8"));
    assert.equal(cfg.accounts[0].secretKeyStore, "keychain");
    assert.equal(cfg.accounts[0].secretKey, undefined, "the Secret Key isn't in the file");
    await ok(kc, ["signout", "--forget"]);
    assert.equal((await runCli(kc, ["whoami"])).code, 3);
  });
}

await step("signout: ends the server session, deletes the session and offline copy; --all --forget", async () => {
  const cliSessions = async () => (await alice.api.sessions()).filter((s) => s.deviceName.startsWith("OpenPassword CLI")).length;
  const before = await cliSessions();
  await ok(cli, ["signout"]);
  assert.equal(await cliSessions(), before - 1, "the server session ended");
  assert.equal((await runCli(cli, ["item", "list"])).code, 3);
  assert.equal(fs.readdirSync(path.join(configDir, "offline")).length, 0, "offline copy deleted");
  assert.equal((await json<{ status: string }[]>(cli, ["account", "list"]))[0].status, "signed out");
  await ok(cli, ["signout", "--all", "--forget"]);
  assert.deepEqual(await json<unknown[]>(cli, ["account", "list"]), []);
});

console.log(`\n${passed} passed in ${((Date.now() - started) / 1000).toFixed(1)}s`);
await proxy.stop();
