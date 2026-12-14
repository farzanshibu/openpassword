/**
 * The built extension (mocked VS Code API) with the real opw against a running server:
 *
 *   node --experimental-strip-types --no-warnings test/opw.e2e.ts \
 *     --server http://127.0.0.1:3651 --data <server data dir> --cli <opw.mjs> --tmp <dir>
 */
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { createAccount, mkTemp, ok, type Runner } from "../../../apps/cli/test/e2e-lib.ts";
import { ShellExecution, Task, activate, open, reset, run, ui, type Terminal } from "./mock-vscode.ts";

const here = path.dirname(fileURLToPath(import.meta.url));
const arg = (name: string, def?: string) => {
  const i = process.argv.indexOf(`--${name}`);
  return i !== -1 ? process.argv[i + 1] : def;
};
const SERVER = arg("server", "http://127.0.0.1:3651")!;
const DATA = arg("data")!;
const CLI = path.resolve(arg("cli", path.join(here, "../../../apps/cli/dist/opw.mjs"))!);
if (!DATA) throw new Error("--data <server data dir> is required");

const work = mkTemp(arg("tmp", os.tmpdir())!, "vscode");
const config = path.join(work, "config");
Object.assign(process.env, { OPENPASSWORD_CONFIG_DIR: config, OPENPASSWORD_KEYCHAIN: "0", NO_COLOR: "1" });
delete process.env.OPENPASSWORD_SERVICE_ACCOUNT_TOKEN;
for (const k of Object.keys(process.env)) if (k.startsWith("OPENPASSWORD_SESSION_")) delete process.env[k];
const cli: Runner = { command: [process.execPath, CLI], env: process.env };

const PASSWORD = "correct horse battery staple 42";
const alice = await createAccount(SERVER, DATA, `vscode-${Date.now().toString(36)}@example.com`, PASSWORD);
const signedIn = await ok(cli, ["signin", "--server", SERVER, "--email", alice.email], { input: `${alice.secretKey}\n${PASSWORD}\n` });
const [, sessionVar, sessionValue] = /^export (OPENPASSWORD_SESSION_[A-Za-z0-9_]+)="([^"]+)"$/m.exec(signedIn.stdout)!;

const extension = await activate();
const begin = () => {
  reset();
  ui.settings = { opwPath: { globalValue: CLI } };
};
let passed = 0;
async function step(name: string, fn: () => Promise<void>) {
  begin();
  await fn();
  passed++;
  console.log(`  ✓ ${name}`);
}
const lastMessage = () => ui.messages.at(-1)?.message ?? "";
const noErrors = () => assert.deepEqual(ui.messages.filter((m) => m.kind === "error"), []);

await step("not signed in: an error that offers to sign in, which opens opw in a terminal", async () => {
  ui.buttons = ["Sign In"];
  await run("openpassword.copyReference", "opw://Personal/x/y");
  assert.match(lastMessage(), /OpenPassword: .*(signed in|session)/i);
  assert.deepEqual(ui.terminals[0].shellArgs.slice(-2), ["signin", "--keychain"]);
});
process.env[sessionVar] = sessionValue;

const SECRET = `p4ss "w0rd" $HOME \\n ${Math.random().toString(36).slice(2)}`;
let reference = "";

await step("save a selection with awkward characters: the item holds exactly that value", async () => {
  const doc = open(path.join(work, ".env"), `DB_PASSWORD=${SECRET}\n`, SECRET);
  ui.picks = ["Personal", "API Credential"];
  await run("openpassword.saveSelection");
  noErrors();
  assert.equal(doc.text, "DB_PASSWORD=opw://Personal/DB_PASSWORD/credential\n");
  reference = "opw://Personal/DB_PASSWORD/credential";
  assert.equal((await ok(cli, ["read", "-n", reference])).stdout, SECRET);
});

await step("a title that needs encoding, and one that starts with a dash", async () => {
  for (const title of ["-weird $name (prod)", "a/b? 100%"]) {
    begin();
    const doc = open(path.join(work, "x.yaml"), "token: sup3r-s3cret-value\n", "sup3r-s3cret-value");
    ui.inputs = [title];
    ui.picks = ["Personal", "Password"];
    await run("openpassword.saveSelection");
    noErrors();
    const inserted = doc.text.slice("token: ".length).trim().replace(/^"|"$/g, "");
    assert.equal((await ok(cli, ["read", "-n", inserted])).stdout, "sup3r-s3cret-value", inserted);
    // and the extension reads its own reference back
    const hover = await ui.hover!.provideHover(doc, doc.positionAt(doc.text.indexOf("opw:") + 2));
    assert.match(hover!.contents.value, /Field:\*\* password/);
  }
});

await step("hover, copy and peek", async () => {
  const doc = open(path.join(work, ".env"), `K="${reference}"\n`, reference);
  const hover = await ui.hover!.provideHover(doc, doc.positionAt(10));
  assert.match(hover!.contents.value, /Item:\*\* DB\\_PASSWORD \\\(api credential\\\)/);
  assert.ok(!hover!.contents.value.includes("w0rd"));
  await run("openpassword.copyReference");
  assert.equal(ui.clipboard, SECRET);
  await run("openpassword.peekReference");
  assert.equal(ui.messages.at(-1)!.detail, SECRET);
});

await step("insert a reference picked from vaults and items", async () => {
  const doc = open(path.join(work, "app.ts"), 'const url = "";\n');
  ui.editor!.selection = doc.select("");
  ui.editor!.selection.start = ui.editor!.selection.end = doc.positionAt(13);
  ui.picks = ["Personal", "DB_PASSWORD", "credential"];
  await run("openpassword.insertReference");
  noErrors();
  assert.equal(doc.text, `const url = "${reference}";\n`);
});

await ok(cli, ["environment", "create", "Dev Env", "PLAIN=hello", "--plain"]);
await ok(cli, ["environment", "set", "Dev Env", "API_KEY"], { input: "k3y-from-the-environment\n" });

/** what VS Code would start: the program, its arguments and the environment on top of its own */
const start = (file: string, args: string[], env: Record<string, string>, input?: string) => spawnSync(file, args, { env: { ...process.env, ...env }, input, encoding: "utf8", cwd: work });

await step("environments: list, a terminal whose shell has the variables", async () => {
  ui.picks = ["Dev Env", "API_KEY"];
  await run("openpassword.listEnvironments");
  noErrors();
  assert.equal((await ok(cli, ["read", "-n", ui.clipboard.replace(/^"|"$/g, "")])).stdout, "k3y-from-the-environment");
  ui.picks = ["Dev Env", "New terminal"];
  await run("openpassword.runWithEnvironment");
  const t: Terminal = ui.terminals[0];
  const r = start(t.shellPath, t.shellArgs, t.env, 'echo "$PLAIN:$API_KEY"\n');
  assert.equal(r.stdout.trim(), "hello:k3y-from-the-environment", r.stderr);
});

await step("environments: a task runs with the variables, its output masked", async () => {
  ui.tasks = [new Task({ type: "shell" }, 2, "show", "Workspace", new ShellExecution('echo "$PLAIN:$API_KEY:$X"', { env: { X: "from the task" } }))];
  ui.picks = ["Dev Env", "Run a task", "show"];
  await run("openpassword.runWithEnvironment");
  noErrors();
  const e = ui.executed[0].execution as { process: string; args: string[]; options: { env: Record<string, string> } };
  const r = start(e.process, e.args, e.options.env);
  assert.equal(r.stdout.trim(), "hello:<concealed by OpenPassword>:from the task", r.stderr);
});

await step("nothing under the work folder holds the values in plain text", async () => {
  const files = (dir: string): string[] => fs.readdirSync(dir, { withFileTypes: true }).flatMap((e) => (e.isDirectory() ? files(path.join(dir, e.name)) : [path.join(dir, e.name)]));
  for (const f of files(work)) for (const value of ["w0rd", "sup3r-s3cret-value", "k3y-from-the-environment"]) assert.ok(!fs.readFileSync(f, "utf8").includes(value), f);
});

await extension.deactivate();
await ok(cli, ["signout", "--forget"]);
fs.rmSync(work, { recursive: true, force: true });
console.log(`\n${passed} steps passed`);
