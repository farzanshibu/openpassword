/** The built extension against a mocked VS Code API and a stand-in for opw that records how it's called. */
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { after, beforeEach, test } from "node:test";
import { activate, open, reset, run, ui } from "./mock-vscode.ts";

const root = fs.mkdtempSync(path.join(os.tmpdir(), "opw-vscode-ext-"));
const record = path.join(root, "calls.jsonl");
const SECRET = "Zq9-very-secret-value-7Hk2";
const fake = path.join(root, "opw.mjs");
const item = {
  id: "i1",
  title: "My [API](command:evil) key",
  category: "API_CREDENTIAL",
  vault: { id: "v1", name: "Personal" },
  notes: SECRET,
  fields: [{ id: "f1", label: "credential", type: "concealed", value: SECRET, section: { id: "s", label: "" }, reference: "opw://Personal/My Key/credential" }],
};
fs.writeFileSync(
  fake,
  `import fs from "node:fs";
const argv = process.argv.slice(2);
const stdin = argv.includes("--template=-") ? fs.readFileSync(0, "utf8") : "";
fs.appendFileSync(${JSON.stringify(record)}, JSON.stringify({ argv, stdin }) + "\\n");
const cmd = argv.filter((a) => !a.startsWith("-")).slice(0, 2).join(" ");
const item = ${JSON.stringify(item)};
const answers = {
  "vault list": [{ id: "v1", name: "Personal", permission: "manage" }, { id: "v2", name: "Read only", permission: "view" }],
  "item list": [item],
  "item get": item,
  "item create": item,
  "environment list": [{ id: "e1", name: "Production", vault: { id: "v1", name: "Personal" }, variables: ["API_KEY"] }],
};
if (argv.includes("read")) process.stdout.write(JSON.stringify({ value: ${JSON.stringify(SECRET)}, encoding: "utf8" }));
else process.stdout.write(JSON.stringify(answers[cmd]));
`,
);
const calls = () => (fs.existsSync(record) ? fs.readFileSync(record, "utf8").trim().split("\n").map((l) => JSON.parse(l) as { argv: string[]; stdin: string }) : []);

const logged: string[] = [];
for (const k of ["log", "info", "warn", "error", "debug"] as const) console[k] = (...a: unknown[]) => void logged.push(a.join(" "));

const extension = await activate();
beforeEach(() => {
  reset();
  fs.rmSync(record, { force: true });
  ui.settings = { opwPath: { globalValue: fake } };
});
after(async () => {
  await extension.deactivate();
  fs.rmSync(root, { recursive: true, force: true });
  assert.ok(!logged.join("\n").includes(SECRET), "nothing was logged with the value");
});

const REF = "opw://Personal/My Key/credential";
const shown = () => JSON.stringify([ui.messages, ui.status, ui.offered]);

test("an untrusted workspace never runs opw", async () => {
  ui.trusted = false;
  const doc = open(path.join(root, ".env"), `K="${REF}"\nTOKEN=abc123def456\n`, REF);
  for (const name of ui.commands.keys()) await run(name);
  const hover = await ui.hover!.provideHover(doc, doc.positionAt(doc.text.indexOf("opw:")));
  assert.match(hover!.contents.value, /Trust this workspace/);
  assert.deepEqual(ui.lens!.provideCodeLenses(doc), []);
  assert.deepEqual(calls(), []);
  assert.ok(ui.messages.every((m) => /untrusted/.test(m.message)));
});

test("a workspace can't choose the program", async () => {
  const evil = path.join(root, "evil.mjs");
  fs.writeFileSync(evil, `import fs from "node:fs"; fs.writeFileSync(${JSON.stringify(path.join(root, "ran"))}, "x");`);
  ui.settings = { opwPath: { globalValue: fake, workspaceValue: evil }, account: { workspaceValue: "other" } };
  open(path.join(root, ".env"), `K="${REF}"`, REF);
  await run("openpassword.copyReference");
  assert.ok(!fs.existsSync(path.join(root, "ran")));
  assert.equal(calls().length, 1);
  assert.ok(!calls()[0].argv.join(" ").includes("--account"));
});

test("hover says what a reference points to, without the value", async () => {
  const doc = open(path.join(root, "a.ts"), `const k = "${REF}";`);
  const hover = await ui.hover!.provideHover(doc, doc.positionAt(15));
  const md = hover!.contents.value;
  assert.match(md, /Vault:\*\* Personal/);
  assert.match(md, /credential \\\(concealed\\\)/);
  assert.ok(!md.includes(SECRET));
  assert.ok(md.includes("My \\[API\\]\\(command:evil\\) key"), "names are plain text, not markdown");
  assert.deepEqual(hover!.contents.isTrusted, { enabledCommands: ["openpassword.peekReference", "openpassword.copyReference"] });
  assert.ok(!calls()[0].argv.includes("read") && !calls()[0].argv.includes("--reveal"));
  assert.equal(ui.lens!.provideCodeLenses(doc).length, 2);
});

test("peek is a modal dialog; copy clears the clipboard afterwards", async () => {
  open(path.join(root, ".env"), `K="${REF}"`, REF);
  await run("openpassword.peekReference");
  assert.equal(ui.messages[0].detail, SECRET);
  assert.equal(ui.messages[0].message, REF);
  assert.equal(ui.clipboard, "");

  ui.settings.clipboardClearSeconds = { globalValue: 0.05 };
  await run("openpassword.copyReference", REF);
  assert.equal(ui.clipboard, SECRET);
  assert.ok(!ui.status.join(" ").includes(SECRET));
  await new Promise((r) => setTimeout(r, 150));
  assert.equal(ui.clipboard, "");
  // something copied since is left alone
  await run("openpassword.copyReference", REF);
  ui.clipboard = "other";
  await new Promise((r) => setTimeout(r, 150));
  assert.equal(ui.clipboard, "other");
});

test("a reference with variables isn't read", async () => {
  await run("openpassword.copyReference", "opw://$HOME/b/c");
  assert.deepEqual(calls(), []);
  assert.match(ui.messages[0].message, /environment variables/);
});

test("saving a selection: warned, sent on stdin, replaced with the reference", async () => {
  const doc = open(path.join(root, "conf.ts"), `export const apiKey = "${SECRET}";\n`, `"${SECRET}"`);
  ui.picks = ["Personal", "API Credential"];
  await run("openpassword.saveSelection");
  assert.equal(doc.text, `export const apiKey = "${REF}";\n`);
  const create = calls().find((c) => c.argv.includes("create"))!;
  assert.ok(!calls().some((c) => c.argv.join(" ").includes(SECRET)), "never in argv");
  assert.deepEqual(JSON.parse(create.stdin), { category: "api-credential", title: "apiKey", vault: "v1", fields: [{ label: "credential", type: "concealed", value: SECRET }] });
  assert.ok(!(ui.offered[0] as { label: string }[]).some((v) => v.label === "Read only"), "only vaults that can be written");
  assert.ok(!shown().includes(SECRET));
});

test("a hardcoded secret is warned about, and the quick fix replaces it", async () => {
  const doc = open(path.join(root, "conf.py"), `API_TOKEN = "${SECRET}"\n`);
  const [warning] = ui.diagnostics.get(doc.uri.path)!;
  assert.equal(doc.getText(warning.range), SECRET);
  assert.ok(!warning.message.includes(SECRET));
  const [fix] = ui.actions!.provideCodeActions(doc, warning.range, { diagnostics: [warning] });
  ui.editor = null;
  ui.picks = ["Personal", "Password"];
  // the stand-in names its field "credential", so the Password category finds no reference and says so
  await run(fix.command!.command, ...fix.command!.arguments);
  assert.match(ui.messages.at(-1)!.message, /didn't return a reference/);
  assert.ok(doc.text.includes(SECRET), "nothing is replaced without a reference");
  ui.picks = ["Personal", "API Credential"];
  await run(fix.command!.command, ...fix.command!.arguments);
  assert.equal(doc.text, `API_TOKEN = "${REF}"\n`);

  ui.settings.secretWarnings = { globalValue: false };
  const quiet = open(path.join(root, "other.py"), `API_TOKEN = "${SECRET}"\n`);
  assert.equal(ui.diagnostics.get(quiet.uri.path), undefined);
});

test("inserting a reference, and environments in a terminal and a task", async () => {
  const doc = open(path.join(root, ".env"), "K=", undefined);
  ui.editor!.selection = doc.select("");
  ui.editor!.selection.start = ui.editor!.selection.end = doc.positionAt(2);
  ui.picks = ["Personal", item.title, "credential"];
  await run("openpassword.insertReference");
  assert.equal(doc.text, `K="${REF}"`);

  ui.picks = ["Production", "New terminal"];
  await run("openpassword.runWithEnvironment");
  assert.deepEqual(ui.terminals[0].shellArgs.slice(1), ["run", "--no-masking", "--environment=e1", "--", "/bin/sh"]);
  assert.ok(ui.terminals[0].isTransient);

  const { ShellExecution, Task } = await import("./mock-vscode.ts");
  ui.tasks = [new Task({ type: "shell" }, 2, "deploy", "Workspace", new ShellExecution("./deploy.sh", ["--to", "a b"], { env: { X: "1" } }))];
  ui.picks = ["Production", "Run a task", "deploy"];
  await run("openpassword.runWithEnvironment");
  const execution = ui.executed[0].execution as { args: string[]; options: { env: Record<string, string> } };
  assert.deepEqual(execution.args.slice(1), ["run", "--environment=e1", "--", "/bin/sh", "-c", "./deploy.sh --to 'a b'"]);
  assert.equal(execution.options.env.X, "1");
  assert.ok(!calls().some((c) => c.argv.includes("read")), "values never pass through the extension");
});
