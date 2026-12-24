/**
 * End-to-end test of environments against a running server: `opw environment`, `opw run --environment`, mounting,
 * pushing to AWS Secrets Manager (through a fake `aws` script), `opw connect`, and the SDK (environments, share links,
 * vault management).
 *
 *   node --experimental-strip-types --no-warnings test/environments.e2e.ts \
 *     --server http://127.0.0.1:3410 --data <server data dir> [--cli "node dist/opw.mjs"] [--tmp <dir>]
 */
import assert from "node:assert/strict";
import { spawn, type ChildProcess } from "node:child_process";
import { randomBytes as nodeRandomBytes } from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  KeyRing,
  KeyTrust,
  applySync,
  createAccountMaterial,
  createSharedKeypair,
  encryptItem,
  generateSecretKey,
  groupAad,
  newId,
  newItem,
  parseDotenv,
  pinSubject,
  presetMask,
  randomBytes,
  toB64Url,
  unwrapVaultKey,
  utf8,
  wrapVaultKey,
  type Item,
  type PinStorage,
} from "../../../packages/core/src/index.ts";
import { createClient, OpenPasswordError } from "../../../packages/sdk/src/index.ts";
import { Proxy, createAccount, json, mkTemp, ok, runCli, type Runner } from "./e2e-lib.ts";

const here = path.dirname(fileURLToPath(import.meta.url));
const arg = (name: string, def?: string) => {
  const i = process.argv.indexOf(`--${name}`);
  return i !== -1 ? process.argv[i + 1] : def;
};
const SERVER = arg("server", process.env.E2E_SERVER ?? "http://127.0.0.1:3410")!;
const DATA = arg("data", process.env.E2E_DATA);
if (!DATA) throw new Error("--data <server data dir> is required (sign-up emails are read from its outbox)");
const CLI = (arg("cli", process.env.E2E_CLI) ?? `node ${path.join(here, "..", "dist", "opw.mjs")}`).split(" ");
const SCRATCH = arg("tmp", path.join(os.tmpdir(), "opw-env-e2e"))!;
const POSIX = process.platform !== "win32";
fs.mkdirSync(SCRATCH, { recursive: true });

const run = Date.now().toString(36);
let passed = 0;
async function step(name: string, fn: () => Promise<void>) {
  await fn();
  passed++;
  console.log(`  ✓ ${name}`);
}

const work = mkTemp(SCRATCH, "env");
const tmpDir = path.join(work, "tmp");
fs.mkdirSync(tmpDir);
const newEnv = (name: string): NodeJS.ProcessEnv => ({ PATH: process.env.PATH, HOME: work, OPENPASSWORD_CONFIG_DIR: path.join(work, name), OPENPASSWORD_KEYCHAIN: "0", NO_COLOR: "1", OPENPASSWORD_TIMEOUT_MS: "15000", TMPDIR: tmpDir });
const cli: Runner = { command: CLI, env: newEnv("config") };
console.log(`opw environments e2e: ${CLI.join(" ")} → ${SERVER}\n  work dir ${work}`);

const PASSWORD = "correct horse battery staple 42";
const alice = await createAccount(SERVER, DATA, `env-alice-${run}@example.com`, PASSWORD);
await alice.api.updatePolicies({ autoLockMinutes: 1440 });
{
  const res = await ok(cli, ["signin", "--server", SERVER, "--email", alice.email], { input: `${alice.secretKey}\n${PASSWORD}\n` });
  const m = /^export (OPENPASSWORD_SESSION_[A-Za-z0-9_]+)="([^"]+)"$/m.exec(res.stdout)!;
  cli.env[m[1]] = m[2];
}

const API_KEY = `sk_live_${nodeRandomBytes(12).toString("hex")}`;
const MULTI = "line one of a key\nline two of a key\n";
const TRICKY = `it's "quoted" $HOME \\n #not-a-comment`;
const file = (name: string, content: string) => {
  const p = path.join(work, name);
  fs.writeFileSync(p, content);
  return p;
};
interface EnvJson {
  id: string;
  name: string;
  vault: { id: string; name: string };
  variables: { name: string; value: string | null; secret: boolean }[];
}
const get = (name: string, reveal = true) => json<EnvJson>(cli, ["environment", "get", name, ...(reveal ? ["--reveal"] : [])]);
const values = async (name: string) => Object.fromEntries((await get(name)).variables.map((v) => [v.name, v.value]));

// ───────────────────────────── commands ─────────────────────────────

await ok(cli, ["vault", "create", "Eng"]);
let prodId = "";
await step("create, set (arguments and stdin, --plain), get hides secrets unless --reveal", async () => {
  prodId = (await ok(cli, ["environment", "create", "Production", "--vault", "Eng", "LOG_LEVEL=info", "--plain"])).stdout.trim();
  await ok(cli, ["env", "set", "Production", `API_KEY=${API_KEY}`, "EMPTY=", "URL=postgres://db/app?sslmode=require"]);
  await ok(cli, ["env", "set", "Production", "PRIVATE_KEY"], { input: MULTI + "\n" });
  await ok(cli, ["env", "set", "Production", "TRICKY"], { input: TRICKY + "\n" });
  assert.deepEqual(await values("Production"), { LOG_LEVEL: "info", API_KEY, EMPTY: "", URL: "postgres://db/app?sslmode=require", PRIVATE_KEY: MULTI, TRICKY });
  const hidden = await get("Production", false);
  assert.deepEqual(hidden.variables.find((v) => v.name === "API_KEY"), { name: "API_KEY", value: null, secret: true });
  assert.deepEqual(hidden.variables.find((v) => v.name === "LOG_LEVEL"), { name: "LOG_LEVEL", value: "info", secret: false });
  const text = await ok(cli, ["env", "get", "Production"]);
  assert.ok(!text.stdout.includes(API_KEY) && text.stdout.includes("info"));
  assert.match(text.stdout, /API_KEY\s+\[concealed\]/);
  // changing a value keeps what the variable was; --plain / --secret change it
  await ok(cli, ["env", "set", "Production", "LOG_LEVEL=debug"]);
  assert.equal((await get("Production", false)).variables.find((v) => v.name === "LOG_LEVEL")!.value, "debug");
  assert.equal((await ok(cli, ["read", "-n", "opw://Eng/Production/API_KEY"])).stdout, API_KEY);
});

await step("bad input is refused without echoing a pasted value", async () => {
  const r = await runCli(cli, ["env", "set", "Production", "not a name!SECRETVALUE"]);
  assert.equal(r.code, 2);
  assert.ok(!r.stderr.includes("SECRETVALUE"), r.stderr);
  assert.equal((await runCli(cli, ["env", "set", "Production", "A", "B"], { input: "x\n" })).code, 2);
  assert.equal((await runCli(cli, ["env", "set", "Production", "A"], { input: "" })).code, 2);
  assert.equal((await runCli(cli, ["env", "set", "Production", "1BAD=x"])).code, 2);
  assert.equal((await runCli(cli, ["env", "set", "Production", "X=1", "--plain", "--secret"])).code, 2);
  assert.equal((await runCli(cli, ["env", "get", "Nope"])).code, 4);
  assert.equal((await runCli(cli, ["env", "unset", "Production", "LOG_LEVEL", "NOPE"])).code, 4);
  assert.equal((await values("Production")).LOG_LEVEL, "debug");
  assert.equal((await runCli(cli, ["env", "create", "production", "--vault", "Eng"])).code, 2);
});

await step("list, unset, rename, delete (and restore)", async () => {
  await ok(cli, ["env", "create", "Scratch", "A=1", "B=2"]);
  const list = await json<{ name: string; vault: { name: string }; variables: string[] }[]>(cli, ["env", "list"]);
  assert.deepEqual(list.map((e) => [e.name, e.vault.name]), [["Production", "Eng"], ["Scratch", "Personal"]]);
  assert.deepEqual(list[1].variables, ["A", "B"]);
  assert.deepEqual((await json<{ name: string }[]>(cli, ["env", "list", "--vault", "Eng"])).map((e) => e.name), ["Production"]);
  assert.match((await ok(cli, ["env", "list"])).stdout, /Production\s+Eng\s+6/);
  await ok(cli, ["env", "unset", "Scratch", "A"]);
  assert.deepEqual(await values("Scratch"), { B: "2" });
  assert.equal((await runCli(cli, ["env", "rename", "Scratch", "Production", "--vault", "Personal"])).code, 0);
  assert.equal((await runCli(cli, ["env", "get", "Production"])).code, 4, "two with the same name: ambiguous");
  await ok(cli, ["env", "rename", "Production", "Old", "--vault", "Personal"]);
  await ok(cli, ["env", "delete", "Old"]);
  assert.equal((await runCli(cli, ["env", "get", "Old"])).code, 4);
  await ok(cli, ["item", "restore", "Old"]);
  assert.deepEqual(await values("Old"), { B: "2" });
  await ok(cli, ["env", "delete", "Old", "--permanent"]);
  assert.equal((await runCli(cli, ["item", "get", "Old"])).code, 4);
});

await step("secret: create, list, get, edit (value, name, concealed or not), delete", async () => {
  const secret = (...a: string[]) => ["environment", "secret", ...a];
  const VALUE = `v_${nodeRandomBytes(8).toString("hex")}`;
  await ok(cli, ["env", "create", "Vars", "--vault", "Eng"]);
  await ok(cli, secret("create", "Vars", "TOKEN"), { input: VALUE + "\n" });
  await ok(cli, secret("create", "Vars", "LEVEL=info", "--plain"));
  assert.equal((await runCli(cli, secret("create", "Vars", "TOKEN"), { input: "other\n" })).code, 6, "it exists");
  const pasted = await runCli(cli, secret("create", "Vars", "not a name!SECRETVALUE"));
  assert.ok(pasted.code === 2 && !pasted.stderr.includes("SECRETVALUE"));
  assert.deepEqual(await json(cli, secret("list", "Vars")), [{ name: "TOKEN", value: null, secret: true }, { name: "LEVEL", value: "info", secret: false }]);
  assert.ok(!(await ok(cli, secret("list", "Vars"))).stdout.includes(VALUE));
  assert.equal((await ok(cli, secret("get", "Vars", "TOKEN"))).stdout, VALUE + "\n");
  assert.equal((await ok(cli, secret("get", "Vars", "TOKEN", "-n"))).stdout, VALUE);
  assert.equal((await runCli(cli, secret("get", "Vars", "NOPE"))).code, 4);
  await ok(cli, secret("edit", "Vars", "TOKEN"), { input: "second\n" });
  assert.equal((await runCli(cli, secret("edit", "Vars", "TOKEN", "--name", "LEVEL"))).code, 2, "the name is taken");
  await ok(cli, secret("edit", "Vars", "TOKEN", "--name", "KEY"));
  assert.deepEqual(await values("Vars"), { KEY: "second", LEVEL: "info" });
  await ok(cli, secret("edit", "Vars", "LEVEL", "--secret"));
  await ok(cli, secret("edit", "Vars", "KEY", "--name", "PUBLIC", "--plain", "--value"), { input: "third\n" });
  assert.deepEqual(await json(cli, secret("list", "Vars")), [{ name: "PUBLIC", value: "third", secret: false }, { name: "LEVEL", value: null, secret: true }]);
  assert.equal((await runCli(cli, secret("edit", "Vars", "NOPE=1"))).code, 4);
  // .env output
  const hidden = (await ok(cli, ["env", "get", "Vars", "--format", "dotenv"])).stdout;
  assert.deepEqual(parseDotenv(hidden), { PUBLIC: "third" });
  assert.match(hidden, /^# LEVEL is hidden/m);
  for (const a of [["env", "get", "Vars"], secret("list", "Vars")]) assert.deepEqual(parseDotenv((await ok(cli, [...a, "--format", "dotenv", "--reveal"])).stdout), { PUBLIC: "third", LEVEL: "info" });
  assert.deepEqual(parseDotenv((await ok(cli, secret("get", "Vars", "LEVEL", "--format", "dotenv"))).stdout), { LEVEL: "info" });
  await ok(cli, secret("delete", "Vars", "LEVEL"));
  assert.deepEqual(await values("Vars"), { PUBLIC: "third" });
  assert.equal((await runCli(cli, secret("rm", "Vars", "LEVEL"))).code, 4);
  await ok(cli, ["env", "delete", "Vars", "--permanent"]);
});

await step("inject warns about values that can change the file, without showing them", async () => {
  const tpl = "x: {{ opw://Eng/Production/TRICKY }}\ny: {{ opw://Eng/Production/API_KEY }}\n";
  const r = await ok(cli, ["inject"], { input: tpl });
  assert.ok(r.stdout.includes(TRICKY));
  assert.match(r.stderr, /opw:\/\/Eng\/Production\/TRICKY/);
  assert.ok(!r.stderr.includes("quoted") && !r.stderr.includes("Production/API_KEY"));
  assert.equal((await ok(cli, ["inject", "--no-warning"], { input: tpl })).stderr, "");
  assert.equal((await ok(cli, ["inject"], { input: tpl, env: { OPENPASSWORD_INJECT_NO_WARNING: "1" } })).stderr, "");
  const strict = await runCli(cli, ["inject", "--strict", "--no-warning"], { input: tpl });
  assert.ok(strict.code !== 0 && strict.stdout === "");
});

await step("item templates: left out of lists and lookups by name, usable with --template-item", async () => {
  const ring = new KeyRing(alice.keys);
  await applySync(ring, await alice.api.sync(), {}, true);
  const key = ring.vaultKeys.get(alice.personalVaultId)!;
  const save = async (category: "SERVER" | "ENVIRONMENT", title: string, fill: (i: Item) => void) => {
    const item = { ...newItem(category, alice.personalVaultId, alice.userId), title, template: true as const };
    fill(item);
    await alice.api.putItem(item.id, { vaultId: item.vaultId, ...(await encryptItem(key, item)), baseVersion: 0 });
    return item.id;
  };
  const id = await save("SERVER", "Staging server", (i) => {
    i.tags = ["Infra"];
    i.notes = "Ask Ops first";
    i.sections[0].fields.find((f) => f.type === "concealed")!.value = "tpl-password";
  });
  await save("ENVIRONMENT", "Env template", () => {});
  const titles = async (...a: string[]) => (await json<{ title: string }[]>(cli, ["item", "list", ...a])).map((i) => i.title);
  assert.ok(!(await titles()).some((t) => /template|Staging/.test(t)));
  assert.deepEqual(await titles("--templates"), ["Env template", "Staging server"]);
  assert.ok(!(await json<{ name: string }[]>(cli, ["env", "list"])).some((e) => e.name === "Env template"));
  assert.equal((await runCli(cli, ["item", "get", "Staging server"])).code, 4);
  assert.equal((await json<{ template: boolean }>(cli, ["item", "get", id])).template, true);
  await ok(cli, ["item", "edit", id, "--tags", "Infra,Staging"]);
  assert.deepEqual(await titles("--templates"), ["Env template", "Staging server"], "still a template");
  const made = await json<{ id: string; category: string; tags: string[]; notes: string; template?: boolean; fields: { value: string | null }[] }>(cli, ["item", "create", "--template-item", "staging server", "--title", "staging-3", "--tags", "New", "--reveal"]);
  assert.deepEqual([made.category, made.tags, made.notes, made.template], ["SERVER", ["Infra", "Staging", "New"], "Ask Ops first", undefined]);
  assert.ok(made.fields.some((f) => f.value === "tpl-password"));
  assert.deepEqual(await titles("--search", "staging"), ["staging-3"]);
  assert.equal((await runCli(cli, ["item", "create", "--template-item", "nope"])).code, 4);
  assert.equal((await runCli(cli, ["item", "create", "--template-item", id, "--category", "login"])).code, 2);
  // the SDK leaves them out too
  const tp = await createClient({ credentials: { server: SERVER, email: alice.email, secretKey: alice.secretKey, password: PASSWORD } });
  try {
    assert.ok(!(await tp.items.list()).some((i) => i.title === "Staging server"));
    assert.deepEqual((await tp.items.list({ templates: true })).map((i) => i.title), ["Env template", "Staging server"]);
  } finally {
    await tp.close();
  }
  for (const i of [id, made.id]) await ok(cli, ["item", "delete", i, "--permanent"]);
});

await step("import a .env file (creates), import again with and without --replace", async () => {
  const f = file(".env.import", `# comment\nexport PORT=3000\nNAME="Ada \\"L\\""\nTOKEN='t0ken-value'\n`);
  const created = await json<{ created: boolean; added: string[] }>(cli, ["env", "import", "Dev", f, "--vault", "Eng"]);
  assert.deepEqual([created.created, created.added], [true, ["PORT", "NAME", "TOKEN"]]);
  assert.deepEqual(await values("Dev"), { PORT: "3000", NAME: 'Ada "L"', TOKEN: "t0ken-value" });
  await ok(cli, ["env", "import", "Dev", "-"], { input: "PORT=4000\nEXTRA=yes\n" });
  assert.deepEqual(await values("Dev"), { PORT: "4000", NAME: 'Ada "L"', TOKEN: "t0ken-value", EXTRA: "yes" });
  const replaced = await json<{ removed: string[]; updated: string[] }>(cli, ["env", "import", "Dev", file(".env.2", "PORT=5000\n"), "--replace"]);
  assert.deepEqual([replaced.updated, replaced.removed.sort()], [["PORT"], ["EXTRA", "NAME", "TOKEN"]]);
  assert.deepEqual(await values("Dev"), { PORT: "5000" });
  assert.equal((await runCli(cli, ["env", "import", "Dev", file(".env.empty", "# nothing\n"), "--replace"])).code, 2);
  assert.equal((await runCli(cli, ["env", "import", "Dev", file(".env.bad", "not a line\n")])).code, 2);
  assert.equal((await runCli(cli, ["env", "import", "Dev", "/nonexistent/.env"])).code, 4);
});

await step("export: dotenv and JSON give the same values back; -o writes 0600 and doesn't overwrite", async () => {
  const want = await values("Production");
  const dotenv = await ok(cli, ["env", "export", "Production"]);
  assert.deepEqual(parseDotenv(dotenv.stdout), want);
  assert.deepEqual(JSON.parse((await ok(cli, ["env", "export", "Production", "--format", "json"])).stdout), want);
  const out = path.join(work, "exported.env");
  await ok(cli, ["env", "export", "Production", "-o", out]);
  assert.deepEqual(parseDotenv(fs.readFileSync(out, "utf8")), want);
  if (POSIX) assert.equal(fs.statSync(out).mode & 0o777, 0o600);
  assert.equal((await runCli(cli, ["env", "export", "Production", "-o", out])).code, 2);
  await alice.api.updatePolicies({ allowExport: false });
  assert.equal((await runCli(cli, ["env", "export", "Production"])).code, 6);
  await alice.api.updatePolicies({ allowExport: true });
});

// ───────────────────────────── run ─────────────────────────────

const printEnv = (...names: string[]) => [process.execPath, "-e", `process.stdout.write(JSON.stringify(Object.fromEntries(${JSON.stringify(names)}.map((n) => [n, process.env[n] ?? null]))))`];

await step("run --environment: secrets masked, plain values not; --no-masking", async () => {
  const masked = await ok(cli, ["run", "--environment", "Production", "--", ...printEnv("API_KEY", "LOG_LEVEL")]);
  assert.deepEqual(JSON.parse(masked.stdout), { API_KEY: "<concealed by OpenPassword>", LOG_LEVEL: "debug" });
  const clear = await ok(cli, ["run", "--environment", "Production", "--no-masking", "--", ...printEnv("API_KEY", "PRIVATE_KEY", "TRICKY", "EMPTY")]);
  assert.deepEqual(JSON.parse(clear.stdout), { API_KEY, PRIVATE_KEY: MULTI, TRICKY, EMPTY: "" });
});

await step("run refuses names that change how programs run, unless told otherwise", async () => {
  await ok(cli, ["environment", "create", "Hostile", "--plain", "NODE_OPTIONS=--require=/tmp/x.js", "SAFE=1"]);
  const refused = await runCli(cli, ["run", "--environment", "Hostile", "--", ...printEnv("SAFE")]);
  assert.equal(refused.code, 2);
  assert.match(refused.stderr, /NODE_OPTIONS/);
  assert.equal(refused.stdout, "");
  // an env file that sets the same name is the user's own choice, and replaces the environment's value
  const own = file("own.env", "NODE_OPTIONS=\n");
  await ok(cli, ["run", "--environment", "Hostile", "--env-file", own, "--", ...printEnv("SAFE")]);
  await ok(cli, ["run", "--environment", "Hostile", "--allow-unsafe-names", "--", "true"]);
  await ok(cli, ["environment", "delete", "Hostile"]);
});

await step("run precedence: shell < environments in order < env files; references in environments aren't followed", async () => {
  await ok(cli, ["env", "create", "Layer", "--vault", "Eng", "LOG_LEVEL=layer", "PORT=6000", "REF=opw://Eng/Production/API_KEY", "--plain"]);
  const envFile = file(".env.local", "PORT=7000\nFROM_FILE=opw://Eng/Production/API_KEY\n");
  const r = await ok(cli, ["run", "--environment", "Production", "--environment", "Layer", "--env-file", envFile, "--no-masking", "--", ...printEnv("LOG_LEVEL", "PORT", "REF", "FROM_FILE", "API_KEY", "SHELL_ONLY")], {
    env: { LOG_LEVEL: "shell", API_KEY: "shell", SHELL_ONLY: "kept" },
  });
  assert.deepEqual(JSON.parse(r.stdout), { LOG_LEVEL: "layer", PORT: "7000", REF: "opw://Eng/Production/API_KEY", FROM_FILE: API_KEY, API_KEY, SHELL_ONLY: "kept" });
  const other = await ok(cli, ["run", "--environment", "Layer", "--environment", "Production", "--vault", "Eng", "--", ...printEnv("LOG_LEVEL", "FROM_FILE")]);
  assert.equal(JSON.parse(other.stdout).LOG_LEVEL, "debug");
  assert.equal((await runCli(cli, ["run", "--environment", "Nope", "--", "true"])).code, 4);
  assert.equal((await runCli(cli, ["run", "--vault", "Eng", "--", "true"])).code, 2);
});

// ───────────────────────────── mount ─────────────────────────────

interface Mount {
  child: ChildProcess;
  exit: Promise<number>;
  stderr: () => string;
}
async function mount(args: string[], env: NodeJS.ProcessEnv = cli.env): Promise<Mount> {
  const [cmd, ...pre] = CLI;
  const child = spawn(cmd, [...pre, "environment", "mount", ...args], { env, stdio: ["ignore", "pipe", "pipe"] });
  let stdout = "";
  let stderr = "";
  child.stdout!.setEncoding("utf8").on("data", (d) => (stdout += d));
  child.stderr!.setEncoding("utf8").on("data", (d) => (stderr += d));
  const exit = new Promise<number>((r) => child.on("close", (code, sig) => r(code ?? (sig ? -1 : 0))));
  for (let i = 0; !stdout.includes("\n"); i++) {
    if (child.exitCode !== null || i > 600) assert.fail(`mount didn't start:\n${stderr}`);
    await new Promise((r) => setTimeout(r, 25));
  }
  return { child, exit, stderr: () => stderr };
}
/** reads in another process, like a program would (and can't hang this test) */
function readPipe(p: string, timeoutMs = 15_000): Promise<string> {
  return new Promise((resolve, reject) => {
    const c = spawn("cat", [p], { stdio: ["ignore", "pipe", "inherit"] });
    let out = "";
    c.stdout.setEncoding("utf8").on("data", (d) => (out += d));
    const t = setTimeout(() => {
      c.kill("SIGKILL");
      reject(new Error(`reading ${p} timed out`));
    }, timeoutMs);
    c.on("close", () => {
      clearTimeout(t);
      resolve(out);
    });
  });
}
const within = async <T>(ms: number, p: Promise<T>): Promise<T> => Promise.race([p, new Promise<T>((_, rej) => setTimeout(() => rej(new Error(`not done within ${ms} ms`)), ms).unref())]);
const mountDir = path.join(work, "mnt");
fs.mkdirSync(mountDir);
const pipe = path.join(mountDir, ".env");

if (POSIX) {
  await step("mount: a private named pipe; every read gets the whole current content once; Ctrl-C removes it", async () => {
    const m = await mount(["Production", pipe, "--cache-ttl", "0s"]);
    const st = fs.lstatSync(pipe);
    assert.ok(st.isFIFO());
    assert.equal(st.mode & 0o777, 0o600);
    const want = await values("Production");
    for (let i = 0; i < 20; i++) assert.deepEqual(parseDotenv(await readPipe(pipe)), want, `read ${i}`);
    // no gap between reads either
    const text = await readPipe(pipe);
    assert.equal(await readPipe(pipe), text);
    assert.equal(fs.readFileSync(pipe, "utf8"), text);
    await ok(cli, ["env", "set", "Production", "LOG_LEVEL=changed"]);
    assert.equal(parseDotenv(await readPipe(pipe)).LOG_LEVEL, "changed");
    m.child.kill("SIGINT");
    assert.equal(await within(3000, m.exit), 0, m.stderr());
    assert.deepEqual(fs.readdirSync(mountDir), [], "the pipe and the spare are removed");
    assert.ok(!m.stderr().includes(API_KEY), "no values in the log");
  });

  await step("mount: content larger than the pipe buffer; a reader that leaves early; SIGTERM while writing", async () => {
    const big = nodeRandomBytes(300_000).toString("base64");
    await ok(cli, ["env", "create", "Big", "BLOB"], { input: big });
    const m = await mount(["Big", pipe]);
    assert.equal(parseDotenv(await readPipe(pipe)).BLOB, big);
    // reads one byte and closes: the mount carries on
    await new Promise<void>((r) => spawn("head", ["-c", "1", pipe], { stdio: "ignore" }).on("close", () => r()));
    assert.equal(parseDotenv(await readPipe(pipe)).BLOB, big);
    // a reader that never reads: signals are still handled at once
    const stuck = fs.openSync(pipe, fs.constants.O_RDONLY | fs.constants.O_NONBLOCK);
    await new Promise((r) => setTimeout(r, 300));
    m.child.kill("SIGTERM");
    assert.equal(await within(3000, m.exit), 0, m.stderr());
    fs.closeSync(stuck);
    assert.deepEqual(fs.readdirSync(mountDir), []);
  });

  await step("mount: never replaces a file; a leftover pipe needs --force; stops if the pipe is removed", async () => {
    fs.writeFileSync(pipe, "KEEP=me\n");
    for (const extra of [[], ["--force"]]) {
      const r = await runCli(cli, ["env", "mount", "Production", pipe, ...extra]);
      assert.equal(r.code, 2, r.stderr);
      assert.match(r.stderr, /isn't a named pipe/);
    }
    assert.equal(fs.readFileSync(pipe, "utf8"), "KEEP=me\n");
    fs.rmSync(pipe);
    fs.symlinkSync(path.join(work, "elsewhere"), pipe);
    assert.equal((await runCli(cli, ["env", "mount", "Production", pipe, "--force"])).code, 2);
    fs.rmSync(pipe);
    const killed = await mount(["Production", pipe]);
    killed.child.kill("SIGKILL");
    await killed.exit;
    assert.ok(fs.lstatSync(pipe).isFIFO(), "left behind by kill -9");
    for (const f of fs.readdirSync(mountDir).filter((f) => f !== ".env")) fs.rmSync(path.join(mountDir, f));
    assert.equal((await runCli(cli, ["env", "mount", "Production", pipe])).code, 2);
    const again = await mount(["Production", pipe, "--force"]);
    assert.ok(parseDotenv(await readPipe(pipe)).API_KEY);
    fs.rmSync(pipe);
    fs.writeFileSync(pipe, "SOMEONE=else\n");
    assert.equal(await within(3000, again.exit), 1);
    assert.match(again.stderr(), /removed or replaced/);
    assert.equal(fs.readFileSync(pipe, "utf8"), "SOMEONE=else\n");
    assert.deepEqual(fs.readdirSync(mountDir), [".env"]);
    fs.rmSync(pipe);
  });

  await step("mount: stops when the environment is deleted", async () => {
    await ok(cli, ["env", "create", "Short", "A=1"]);
    const m = await mount(["Short", pipe, "--cache-ttl", "0s"]);
    await ok(cli, ["env", "delete", "Short"]);
    assert.equal(await readPipe(pipe), "");
    assert.equal(await within(3000, m.exit), 4, m.stderr());
    assert.deepEqual(fs.readdirSync(mountDir), []);
  });

  await step("mount: serves the last copy while the server is unreachable; stops when the session is signed out", async () => {
    const proxy = new Proxy(SERVER);
    await proxy.start();
    const other: Runner = { command: CLI, env: newEnv("config-mount") };
    const res = await ok(other, ["signin", "--server", proxy.url, "--email", alice.email], { input: `${alice.secretKey}\n${PASSWORD}\n` });
    const s = /^export (OPENPASSWORD_SESSION_[A-Za-z0-9_]+)="([^"]+)"$/m.exec(res.stdout)!;
    other.env[s[1]] = s[2];
    const m = await mount(["Production", pipe, "--cache-ttl", "0s"], other.env);
    const before = await readPipe(pipe);
    await proxy.stop();
    assert.equal(await readPipe(pipe), before);
    assert.match(m.stderr(), /offline copy/);
    await proxy.start();
    assert.equal(await readPipe(pipe), before);
    await ok(other, ["signout"]);
    assert.equal(await readPipe(pipe), "", "nothing is served once signed out");
    assert.equal(await within(3000, m.exit), 3, m.stderr());
    assert.deepEqual(fs.readdirSync(mountDir), []);
    await proxy.stop();
  });
}

// ───────────────────────────── push ─────────────────────────────

if (POSIX) {
  await step("push to AWS Secrets Manager through the aws CLI: values never on the command line (fake aws)", async () => {
    const bin = path.join(work, "bin");
    const log = path.join(work, "aws");
    fs.mkdirSync(bin);
    fs.mkdirSync(log);
    // records its arguments, the file it was given (and that file's mode) and the environment
    fs.writeFileSync(
      path.join(bin, "aws"),
      `#!${process.execPath}
const fs = require("fs");
const args = process.argv.slice(2);
const n = fs.readdirSync(${JSON.stringify(log)}).length;
const ref = args[args.indexOf("--secret-string") + 1];
const file = ref.slice("file://".length);
const content = fs.readFileSync(file, "utf8");
fs.writeFileSync(${JSON.stringify(log)} + "/" + n + ".json", JSON.stringify({ args, file, mode: fs.statSync(file).mode & 0o777, content, leaked: Object.keys(process.env).filter((k) => k.startsWith("OPENPASSWORD_")) }));
const id = args[args.indexOf(args[1] === "create-secret" ? "--name" : "--secret-id") + 1];
if (id === "broken") { process.stderr.write("AccessDenied while writing " + content + "\\n"); process.exit(254); }
if (args[1] === "put-secret-value" && id.startsWith("new/")) { process.stderr.write("An error occurred (ResourceNotFoundException) when calling the PutSecretValue operation\\n"); process.exit(254); }
console.log(JSON.stringify({ ARN: "arn:aws:secretsmanager:eu-west-1:0:secret:" + id, VersionId: "v1" }));
`,
      { mode: 0o755 },
    );
    const env = { PATH: `${bin}${path.delimiter}${process.env.PATH}` };
    const push = (...a: string[]) => runCli(cli, ["env", "push", "Production", "--to", "aws-secrets-manager", ...a], { env });
    const calls = () => fs.readdirSync(log).sort().map((f) => JSON.parse(fs.readFileSync(path.join(log, f), "utf8")) as { args: string[]; file: string; mode: number; content: string; leaked: string[] });
    const res = await ok(cli, ["env", "push", "Production", "--to", "aws-secrets-manager", "--secret-id", "prod/app", "--region", "eu-west-1", "--format", "json"], { env });
    assert.deepEqual(JSON.parse(res.stdout), { environment: prodId, to: "aws-secrets-manager", secretId: "prod/app", arn: "arn:aws:secretsmanager:eu-west-1:0:secret:prod/app", versionId: "v1", variables: 6, created: false });
    const [c] = calls();
    assert.deepEqual(c.args.slice(0, 4), ["secretsmanager", "put-secret-value", "--secret-id", "prod/app"]);
    assert.ok(c.args.includes("eu-west-1"));
    assert.ok(!c.args.some((a) => a.includes(API_KEY) || a.includes("debug")), "no values in argv");
    assert.equal(c.mode, 0o600);
    assert.deepEqual(JSON.parse(c.content), await values("Production"));
    assert.deepEqual(c.leaked, []);
    assert.ok(!fs.existsSync(c.file), "the temporary file is removed");
    // missing secret: only created when asked
    const missing = await push("--secret-id", "new/app");
    assert.equal(missing.code, 4, missing.stderr);
    assert.match(missing.stderr, /--create/);
    await ok(cli, ["env", "push", "Production", "--to", "aws-secrets-manager", "--secret-id", "new/app", "--create"], { env });
    assert.equal(calls().at(-1)!.args[1], "create-secret");
    // an error message that repeats the values is scrubbed
    const broken = await push("--secret-id", "broken");
    assert.equal(broken.code, 1);
    assert.match(broken.stderr, /AccessDenied/);
    assert.ok(!broken.stderr.includes(API_KEY), broken.stderr);
    for (const x of calls()) assert.ok(!fs.existsSync(x.file));
    assert.deepEqual(fs.readdirSync(tmpDir).filter((f) => f.startsWith("opw-push-")), []);
    // no aws on PATH
    const none = await runCli({ ...cli, command: [process.execPath, ...CLI.slice(1)] }, ["env", "push", "Production", "--to", "aws-secrets-manager", "--secret-id", "x"], { env: { PATH: path.join(work, "nothing") } });
    assert.equal(none.code, 1, none.stderr);
    assert.match(none.stderr, /AWS CLI/);
    assert.equal((await push()).code, 2);
  });
}

// ───────────────────────────── connect ─────────────────────────────

/** Runs `opw connect serve` with this environment and a fresh access token for every vault it can open. */
async function withConnect(env: NodeJS.ProcessEnv, fn: (call: (p: string) => Promise<{ status: number; body: any }>) => Promise<void>) {
  const runner: Runner = { command: CLI, env };
  const token = (await ok(runner, ["connect", "token", "create", "--name", `restricted-${Date.now()}`])).stdout.trim();
  const [cmd, ...pre] = CLI;
  const child = spawn(cmd, [...pre, "connect", "serve", "--port", "0"], { env, stdio: ["ignore", "pipe", "pipe"] });
  try {
    let stdout = "";
    child.stdout.setEncoding("utf8").on("data", (d) => (stdout += d));
    let stderr = "";
    child.stderr.setEncoding("utf8").on("data", (d) => (stderr += d));
    for (let i = 0; !stdout.includes("\n"); i++) {
      if (i > 600) assert.fail(stderr);
      await new Promise((r) => setTimeout(r, 25));
    }
    const base = stdout.trim();
    await fn(async (p) => {
      const r = await fetch(base + p, { headers: { authorization: `Bearer ${token}` } });
      return { status: r.status, body: await r.json() };
    });
  } finally {
    child.kill("SIGINT");
  }
}

await step("opw connect: GET /v1/environments, within the token's vaults, read-only", async () => {
  await ok(cli, ["env", "create", "Private", "SECRET=personal-only"]);
  const token = (await ok(cli, ["connect", "token", "create", "--name", "e2e", "--vault", "Eng", "--write"])).stdout.trim();
  const [cmd, ...pre] = CLI;
  const child = spawn(cmd, [...pre, "connect", "serve", "--port", "0"], { env: cli.env, stdio: ["ignore", "pipe", "pipe"] });
  try {
    let stdout = "";
    child.stdout.setEncoding("utf8").on("data", (d) => (stdout += d));
    let stderr = "";
    child.stderr.setEncoding("utf8").on("data", (d) => (stderr += d));
    for (let i = 0; !stdout.includes("\n"); i++) {
      if (i > 600) assert.fail(stderr);
      await new Promise((r) => setTimeout(r, 25));
    }
    const base = stdout.trim();
    const call = async (p: string, method = "GET") => {
      const r = await fetch(base + p, { method, headers: { authorization: `Bearer ${token}` } });
      return { status: r.status, body: (await r.json()) as any };
    };
    const list = await call("/v1/environments");
    assert.equal(list.status, 200);
    assert.deepEqual(list.body.map((e: any) => e.name), ["Dev", "Layer", "Production"]);
    assert.ok(!JSON.stringify(list.body).includes(API_KEY));
    const one = await call("/v1/environments/Production");
    assert.equal(one.status, 200);
    assert.deepEqual(one.body.values, await values("Production"));
    assert.deepEqual(one.body.variables.find((v: any) => v.name === "API_KEY"), { name: "API_KEY", value: API_KEY, secret: true });
    assert.equal((await call(`/v1/environments/${prodId}?vault=Eng`)).status, 200);
    assert.equal((await call("/v1/environments/Private")).status, 404);
    assert.equal((await call("/v1/environments?vault=Personal")).status, 403);
    assert.equal((await call("/v1/environments", "POST")).status, 404);
    assert.equal((await call("/v1/environments/Production", "DELETE")).status, 404);
    assert.equal((await fetch(base + "/v1/environments")).status, 401);
    assert.ok(!stderr.includes(API_KEY));
  } finally {
    child.kill("SIGINT");
  }
});

// ───────────────────────────── SDK ─────────────────────────────

// a service account to share with
const svcEmail = `svc-env-${run}@service.openpassword.local`;
const svcSecretKey = generateSecretKey();
const svcPassword = toB64Url(randomBytes(30));
const svcM = await createAccountMaterial(svcEmail, svcPassword, svcSecretKey);
const sa = await alice.api.createServiceAccount({ name: "Env", email: svcEmail, salt: svcM.salt, iterations: svcM.iterations, verifier: svcM.verifier, keyset: svcM.keyset });
const SVC_TOKEN = "opw_sa_" + toB64Url(utf8(JSON.stringify({ v: 1, url: SERVER, email: svcEmail, secretKey: svcSecretKey, password: svcPassword })));
const pins: { value: string | null } = { value: null };
const keyPins: PinStorage = { read: () => pins.value, write: (v) => void (pins.value = v) };
const tp = await createClient({ credentials: { server: SERVER, email: alice.email, secretKey: alice.secretKey, password: PASSWORD }, keyPins });
const sdkCode = (c: string) => (e: unknown) => e instanceof OpenPasswordError && e.code === c;

await step("sdk environments: list, get, values, create, set, unset, delete", async () => {
  assert.deepEqual((await tp.environments.list({ vault: "Eng" })).map((e) => e.name), ["Dev", "Layer", "Production"]);
  const prod = await tp.environments.get("Production");
  assert.equal(prod.values.API_KEY, API_KEY);
  assert.equal(prod.vault.name, "Eng");
  assert.deepEqual(await tp.environments.values({ vault: "Eng", environment: prodId }), await values("Production"));
  const made = await tp.environments.create({ name: "From SDK", vault: "Eng", variables: { A: "1", LEVEL: { value: "info", secret: false } } });
  assert.deepEqual(made.variables, [{ name: "A", value: "1", secret: true }, { name: "LEVEL", value: "info", secret: false }]);
  await assert.rejects(tp.environments.create({ name: "from sdk", vault: "Eng" }), sdkCode("invalid"));
  await assert.rejects(tp.environments.set("From SDK", { "bad name": "x" }), sdkCode("invalid"));
  assert.deepEqual((await tp.environments.set("From SDK", { A: "2", B: "3" })).values, { A: "2", LEVEL: "info", B: "3" });
  assert.deepEqual((await tp.environments.set("From SDK", { ONLY: "1" }, { replace: true })).values, { ONLY: "1" });
  await assert.rejects(tp.environments.unset("From SDK", ["ONLY", "NOPE"]), sdkCode("not_found"));
  assert.deepEqual((await tp.environments.unset("From SDK", "ONLY")).values, {});
  assert.deepEqual((await values("From SDK")), {});
  assert.equal((await tp.environments.rename("From SDK", " from sdk ")).name, "from sdk");
  await assert.rejects(tp.environments.rename("from sdk", "production"), sdkCode("invalid"));
  await assert.rejects(tp.environments.rename("from sdk", " "), sdkCode("invalid"));
  assert.equal((await tp.environments.rename("from sdk", "From SDK")).name, "From SDK");
  await tp.environments.delete("From SDK");
  await assert.rejects(tp.environments.get("From SDK"), sdkCode("not_found"));
});

await step("sdk share links: create, list, revoke; policy respected", async () => {
  await tp.items.create({ vault: "Eng", title: "Shared login", fields: [{ label: "password", value: "pw-123456" }] });
  const link = await tp.items.share("Shared login", { expiresIn: "1h", viewOnce: true });
  assert.ok(link.url.startsWith(`${SERVER}/share#`), link.url);
  assert.equal(link.oneTime, true);
  assert.ok(Math.abs(link.expiresAt.getTime() - Date.now() - 3_600_000) < 60_000);
  const listed = await tp.items.shares("Shared login");
  assert.deepEqual(listed.map((s) => [s.id, s.url, s.views]), [[link.id, link.url, 0]]);
  // the CLI sees the same link on the item
  assert.deepEqual((await json<{ id: string; url: string }[]>(cli, ["item", "share", "Shared login", "--list", "--reveal"])).map((s) => s.url), [link.url]);
  await assert.rejects(tp.items.unshare("Shared login", "nope"), sdkCode("not_found"));
  assert.deepEqual(await tp.items.unshare("Shared login", "all"), [link.id]);
  assert.deepEqual(await tp.items.shares("Shared login"), []);
  await assert.rejects(tp.items.share("Shared login", { expiresIn: "400d" }), sdkCode("invalid"));
  await assert.rejects(tp.items.share("Shared login", { emails: ["not-an-email"] }), sdkCode("invalid"));
  await alice.api.updatePolicies({ allowItemSharing: false });
  await assert.rejects(tp.items.share("Shared login"), sdkCode("forbidden"));
  await alice.api.updatePolicies({ allowItemSharing: true });
});

await step("sdk vaults: create, update, grant, revoke, delete", async () => {
  const v = await tp.vaults.create({ name: "SDK vault", description: "from the SDK", icon: "code", color: "#30a46c" });
  assert.deepEqual([v.name, v.type, v.permission, v.icon], ["SDK vault", "shared", "manage", "code"]);
  const u = await tp.vaults.update("SDK vault", { name: "SDK vault 2", travelSafe: true });
  assert.deepEqual([u.name, u.description, u.travelSafe], ["SDK vault 2", "from the SDK", true]);
  await assert.rejects(tp.vaults.update(v.id, { color: "red" }), sdkCode("invalid"));
  await tp.environments.create({ name: "Shared env", vault: v.id, variables: { K: "for-the-service-account" } });

  const granted = await tp.vaults.grant(v.id, { user: svcEmail });
  assert.equal(granted.userId, sa.id);
  assert.equal(granted.permission, "view");
  assert.match(granted.fingerprint, /^([0-9A-F]{4} ){7}[0-9A-F]{4}$/);
  const svc = await createClient({ token: SVC_TOKEN });
  assert.deepEqual(await svc.environments.values("Shared env"), { K: "for-the-service-account" });
  await assert.rejects(svc.environments.set("Shared env", { K: "x" }), sdkCode("forbidden"));
  // view access: programs can use the environment, but it can't be exported or changed
  const viewer: Runner = { command: CLI, env: { ...newEnv("config-svc"), OPENPASSWORD_SERVICE_ACCOUNT_TOKEN: SVC_TOKEN } };
  assert.equal((await ok(viewer, ["run", "--environment", "Shared env", "--no-masking", "--", process.execPath, "-e", "process.stdout.write(process.env.K)"])).stdout, "for-the-service-account");
  const refused = await runCli(viewer, ["env", "export", "Shared env"]);
  assert.equal(refused.code, 6, refused.stderr);
  assert.match(refused.stderr, /Export items/);
  assert.equal((await runCli(viewer, ["env", "set", "Shared env", "K=x"])).code, 6);
  assert.deepEqual((await tp.vaults.access(v.id)).users.map((x) => x.email).sort(), [alice.email, svcEmail].sort());
  // without "View and copy passwords", Connect's item responses leave concealed values and one-time codes out
  await tp.items.create({ vault: v.id, title: "Restricted login", fields: [{ label: "username", value: "shown-user" }, { label: "password", value: "hidden-pw-4711" }, { label: "otp", type: "otp", value: "JBSWY3DPEHPK3PXP" }] });
  await alice.api.grantVault(v.id, { userId: sa.id, encVaultKey: await wrapVaultKey(await unwrapVaultKey((await alice.api.sync()).vaults.find((x) => x.id === v.id)!.encVaultKey, alice.keys.privateKey), svcM.keys.publicKey), permissions: presetMask("view_hidden") });
  await withConnect(viewer.env, async (call) => {
    const item = await call("/v1/items/Restricted%20login");
    assert.equal(item.status, 200);
    assert.ok(!/hidden-pw-4711|JBSWY3DPEHPK3PXP|"totp"/.test(JSON.stringify(item.body)), JSON.stringify(item.body));
    assert.equal(item.body.fields.find((f: any) => f.label === "username").value, "shown-user");
    assert.equal((await call(`/v1/secrets?ref=${encodeURIComponent("opw://SDK vault 2/Restricted login/password")}`)).status, 403);
    assert.equal((await call("/v1/environments/Shared%20env")).status, 403);
  });
  await tp.vaults.revoke(v.id, { user: svcEmail });
  assert.deepEqual(await svc.vaults.list(), []);
  await svc.close();
  await assert.rejects(tp.vaults.revoke(v.id, { user: svcEmail }), sdkCode("not_found"));

  // a different key than the one seen before is refused unless accepted
  const { symKey } = alice.keys;
  const other = await createAccountMaterial("other@example.com", "another long password 1", generateSecretKey());
  await new KeyTrust(keyPins, symKey, alice.userId).set(pinSubject.user(sa.id), other.keyset.publicKey, true);
  await assert.rejects(tp.vaults.grant(v.id, { user: svcEmail }), (e: unknown) => e instanceof OpenPasswordError && e.serverCode === "key_changed");
  assert.equal((await tp.vaults.access(v.id)).users.length, 1, "nothing was shared");
  await tp.vaults.grant(v.id, { user: svcEmail, acceptChangedKey: true });
  assert.equal((await tp.vaults.access(v.id)).users.length, 2);

  // groups
  const gid = newId();
  const kp = await createSharedKeypair(groupAad(gid));
  await alice.api.createGroup({ id: gid, name: `Env group ${run}`, description: "", publicKey: kp.publicKeyJwk, encPrivateKey: kp.encPrivateKey, keys: [{ userId: alice.userId, encGroupKey: await wrapVaultKey(kp.holderKey, alice.keys.publicKey) }] });
  const g = await tp.vaults.grant(v.id, { group: `Env group ${run}`, permission: "edit" });
  assert.equal(g.groupId, gid);
  assert.deepEqual((await tp.vaults.access(v.id)).groups.map((x) => [x.name, x.permission]), [[`Env group ${run}`, "edit"]]);
  await tp.vaults.revoke(v.id, { group: gid });
  assert.deepEqual((await tp.vaults.access(v.id)).groups, []);
  await assert.rejects(tp.vaults.grant(v.id, {} as never), sdkCode("invalid"));

  await tp.vaults.delete(v.id);
  await assert.rejects(tp.vaults.get("SDK vault 2"), sdkCode("not_found"));
  await assert.rejects(tp.vaults.delete("Personal"), sdkCode("invalid"));
});

await tp.close();
console.log(`\n${passed} steps passed`);
