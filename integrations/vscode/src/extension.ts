/**
 * OpenPassword for VS Code. It drives the installed `opw` and keeps nothing: no keys, no session, no cache of
 * values, no log. In an untrusted workspace it only highlights references and likely secrets.
 */
import * as vscode from "vscode";
import { Client, type EnvironmentMeta, type ItemDetail } from "./client.ts";
import { findSecrets, isConfigFile } from "./detect.ts";
import { EXIT_AUTH, OpwError, findOpw, type Opw } from "./opw.ts";
import { findReferences, parseRef, pickField, referenceText, usesVariables, type Found, type Ref } from "./refs.ts";
import { commandOf } from "./tasks.ts";

const SOURCE = "OpenPassword";
const SCHEMES = [{ scheme: "file" }, { scheme: "untitled" }, { scheme: "vscode-remote" }];
const CACHE_MS = 30_000;

let clipboardTimer: ReturnType<typeof setTimeout> | undefined;
let clearClipboard: (() => Thenable<void>) | undefined;
/** item names, types and references for hovers; never values */
const hoverCache = new Map<string, { at: number; item: Promise<ItemDetail> }>();

/** Settings that decide what gets run come from user settings only, never from the workspace. */
function userSetting<T>(name: string, fallback: T): T {
  const s = vscode.workspace.getConfiguration("openpassword").inspect<T>(name);
  return s?.globalValue ?? s?.defaultValue ?? fallback;
}

function locate(): Opw {
  return findOpw(userSetting("opwPath", ""), { exclude: (vscode.workspace.workspaceFolders ?? []).map((f) => f.uri.fsPath) });
}
const client = () => new Client(locate(), userSetting("account", "").trim());

async function trusted(): Promise<boolean> {
  if (vscode.workspace.isTrusted) return true;
  const manage = "Manage Workspace Trust";
  if ((await vscode.window.showWarningMessage("OpenPassword doesn't run opw in an untrusted workspace.", manage)) === manage) {
    await vscode.commands.executeCommand("workbench.trust.manage");
  }
  return false;
}

async function report(e: unknown) {
  const err = e instanceof OpwError ? e : new OpwError("Something went wrong.");
  const text = [err.message.split("\n")[0], err.hint].filter(Boolean).join(" ");
  const signIn = err.exitCode === EXIT_AUTH ? ["Sign In"] : [];
  if ((await vscode.window.showErrorMessage(`OpenPassword: ${text}`, ...signIn)) === "Sign In") await vscode.commands.executeCommand("openpassword.signIn");
}

/** Every command: trusted workspaces only, errors shown (never logged). */
const command = <A extends unknown[]>(run: (...args: A) => Promise<void>) => async (...args: A) => {
  if (!(await trusted())) return;
  try {
    await run(...args);
  } catch (e) {
    void report(e);
  }
};

const progress = <T>(title: string, work: () => Promise<T>) => vscode.window.withProgress({ location: vscode.ProgressLocation.Window, title: `OpenPassword: ${title}` }, work);

async function pick<T>(items: T[], label: (t: T) => vscode.QuickPickItem, placeHolder: string): Promise<T | undefined> {
  const chosen = await vscode.window.showQuickPick(
    items.map((value) => ({ ...label(value), value })),
    { placeHolder, matchOnDescription: true, matchOnDetail: true },
  );
  return chosen?.value;
}

// ───────────────────────────── references ─────────────────────────────

const referencesIn = (doc: vscode.TextDocument): Found[] => findReferences(doc.getText(), { config: isConfigFile(doc.fileName, doc.languageId) });

/** The reference a command is about: the one given, else the one at the cursor, else one picked from the file. */
async function targetRef(given: unknown): Promise<Ref | undefined> {
  if (typeof given === "string") return parseRef(given) ?? undefined;
  const editor = vscode.window.activeTextEditor;
  const refs = editor ? referencesIn(editor.document) : [];
  if (editor) {
    const at = editor.document.offsetAt(editor.selection.active);
    const here = refs.find((r) => at >= r.start && at <= r.end);
    if (here) return here.ref;
  }
  if (!refs.length) {
    void vscode.window.showInformationMessage("OpenPassword: there's no secret reference in this file.");
    return undefined;
  }
  return (await pick(refs, (r) => ({ label: r.ref.raw }), "Which reference?"))?.ref;
}

function checkReadable(ref: Ref) {
  if (usesVariables(ref.raw)) throw new OpwError("This reference uses environment variables. Resolve it with opw run or opw inject.");
}

async function copyToClipboard(value: string) {
  clearTimeout(clipboardTimer);
  await vscode.env.clipboard.writeText(value);
  const seconds = userSetting("clipboardClearSeconds", 90);
  if (seconds > 0) {
    clearClipboard = async () => {
      clearClipboard = undefined;
      // only if it's still there
      if ((await vscode.env.clipboard.readText()) === value) await vscode.env.clipboard.writeText("");
    };
    clipboardTimer = setTimeout(() => void clearClipboard?.(), seconds * 1000);
  }
  vscode.window.setStatusBarMessage(seconds > 0 ? `OpenPassword: copied. The clipboard is cleared in ${seconds} s.` : "OpenPassword: copied.", 5000);
}

const peek = command(async (given?: unknown) => {
  const ref = await targetRef(given);
  if (!ref) return;
  checkReadable(ref);
  const value = await progress("reading…", () => client().read(ref));
  // a modal dialog: notifications stay around in the notification centre
  if ((await vscode.window.showInformationMessage(ref.raw, { modal: true, detail: value }, "Copy")) === "Copy") await copyToClipboard(value);
});

const copy = command(async (given?: unknown) => {
  const ref = await targetRef(given);
  if (!ref) return;
  checkReadable(ref);
  await copyToClipboard(await progress("reading…", () => client().read(ref)));
});

function lookup(ref: Ref): Promise<ItemDetail> {
  const c = client();
  const key = JSON.stringify([c.globals, ref.vault, ref.item]);
  const hit = hoverCache.get(key);
  if (hit && Date.now() - hit.at < CACHE_MS) return hit.item;
  const item = c.item(ref.item, ref.vault);
  hoverCache.set(key, { at: Date.now(), item });
  item.catch(() => hoverCache.delete(key));
  return item;
}

/** What a reference points to. Item and field names come from shared vaults, so they're added as plain text. */
async function describe(ref: Ref): Promise<vscode.MarkdownString> {
  const md = new vscode.MarkdownString();
  const line = (label: string, value: string) => {
    md.appendMarkdown(`**${label}:** `);
    md.appendText(value);
    md.appendMarkdown("  \n");
  };
  if (!vscode.workspace.isTrusted) {
    md.appendText("OpenPassword secret reference. Trust this workspace to look it up.");
    return md;
  }
  if (usesVariables(ref.raw)) {
    md.appendText("OpenPassword secret reference that uses environment variables: opw run or opw inject resolves it.");
    return md;
  }
  try {
    const item = await lookup(ref);
    const field = pickField(item.fields, ref);
    line("Vault", item.vault.name ?? item.vault.id);
    line("Item", `${item.title} (${item.category.toLowerCase().replace(/_/g, " ")})`);
    if (field === null) {
      line("Problem", `no field "${ref.field}" in this item`);
      return md;
    }
    if (typeof field === "string") line("Field", field);
    else {
      if (field.section.label) line("Section", field.section.label);
      line("Field", `${field.label} (${field.type})`);
    }
    if (ref.attribute !== "value") line("Attribute", ref.attribute);
    const link = (name: string, title: string) => `[${title}](command:${name}?${encodeURIComponent(JSON.stringify([ref.raw])).replace(/\(/g, "%28").replace(/\)/g, "%29")})`;
    md.appendMarkdown(`\n${link("openpassword.peekReference", "Peek")} · ${link("openpassword.copyReference", "Copy")}`);
    md.isTrusted = { enabledCommands: ["openpassword.peekReference", "openpassword.copyReference"] };
  } catch (e) {
    md.appendText(e instanceof OpwError ? `OpenPassword: ${e.message.split("\n")[0]}` : "OpenPassword: couldn't look this up.");
  }
  return md;
}

const hovers: vscode.HoverProvider = {
  async provideHover(doc, position) {
    const at = doc.offsetAt(position);
    const found = referencesIn(doc).find((r) => at >= r.start && at <= r.end);
    if (!found) return undefined;
    return new vscode.Hover(await describe(found.ref), new vscode.Range(doc.positionAt(found.start), doc.positionAt(found.end)));
  },
};

const lenses: vscode.CodeLensProvider = {
  provideCodeLenses(doc) {
    if (!vscode.workspace.isTrusted || !vscode.workspace.getConfiguration("openpassword", doc.uri).get("codeLens", true)) return [];
    return referencesIn(doc).flatMap((r) => {
      const range = new vscode.Range(doc.positionAt(r.start), doc.positionAt(r.end));
      return [
        new vscode.CodeLens(range, { title: "$(eye) Peek", command: "openpassword.peekReference", arguments: [r.ref.raw] }),
        new vscode.CodeLens(range, { title: "$(copy) Copy", command: "openpassword.copyReference", arguments: [r.ref.raw] }),
      ];
    });
  },
};

const insert = command(async () => {
  const editor = vscode.window.activeTextEditor;
  if (!editor) return void vscode.window.showInformationMessage("OpenPassword: open a file to insert into.");
  const c = client();
  const vault = await pick(await progress("listing vaults…", () => c.vaults()), (v) => ({ label: v.name }), "Vault");
  if (!vault) return;
  const items = await progress("listing items…", () => c.items(vault.id));
  if (!items.length) return void vscode.window.showInformationMessage("OpenPassword: that vault has no items.");
  const item = await pick(items, (i) => ({ label: i.title, description: i.category.toLowerCase().replace(/_/g, " ") }), "Item");
  if (!item) return;
  const detail = await progress("reading the item…", () => c.item(item.id, vault.id));
  const choices = detail.fields
    .filter((f) => f.reference && f.type !== "passkey")
    .flatMap((f) => {
      const one = { label: f.label, description: [f.section.label, f.type].filter(Boolean).join(" · "), reference: f.reference! };
      return f.type === "otp" ? [{ ...one, label: `${f.label} (current code)`, reference: `${f.reference}?attribute=otp` }, one] : [one];
    });
  if (!choices.length) return void vscode.window.showInformationMessage("OpenPassword: that item has no fields to refer to.");
  const field = await pick(choices, (f) => ({ label: f.label, description: f.description }), "Field");
  if (!field) return;
  await editor.edit((edit) => {
    for (const s of editor.selections) edit.replace(s, referenceText(field.reference, editor.document.lineAt(s.start.line).text.slice(0, s.start.character)));
  });
});

// ───────────────────────────── saving secrets ─────────────────────────────

/** A name for the new item, from `NAME=` in front of the value, else the file. */
function suggestTitle(doc: vscode.TextDocument, range: vscode.Range): string {
  const before = doc.lineAt(range.start.line).text.slice(0, range.start.character);
  const name = /([A-Za-z_][A-Za-z0-9_.-]{1,60})["']?\s*(?::=|=>|=|:)\s*["'`]?$/.exec(before)?.[1];
  return name ?? doc.uri.path.split("/").pop() ?? "Secret";
}

const save = command(async (uri?: unknown, at?: unknown) => {
  const editor = vscode.window.activeTextEditor;
  const doc = uri instanceof vscode.Uri ? await vscode.workspace.openTextDocument(uri) : editor?.document;
  let range = at instanceof vscode.Range ? at : editor?.selection;
  if (!doc || !range || range.isEmpty) return void vscode.window.showInformationMessage("OpenPassword: select the secret first.");
  let value = doc.getText(range);
  // quotes around the selection stay in the file
  if (value.length > 2 && /^(["'`])[\s\S]*\1$/.test(value) && !value.slice(1, -1).includes(value[0])) {
    value = value.slice(1, -1);
    range = new vscode.Range(doc.positionAt(doc.offsetAt(range.start) + 1), doc.positionAt(doc.offsetAt(range.end) - 1));
  }
  if (!value.trim()) return;
  if (value.startsWith("opw://")) return void vscode.window.showInformationMessage("OpenPassword: that's already a secret reference.");
  const c = client();
  const vaults = (await progress("listing vaults…", () => c.vaults())).filter((v) => v.permission !== "view");
  const title = (await vscode.window.showInputBox({ prompt: "Title of the new item", value: suggestTitle(doc, range), validateInput: (t) => (t.trim() ? null : "Give it a title.") }))?.trim();
  if (!title) return;
  const vault = await pick(vaults, (v) => ({ label: v.name }), "Save in which vault?");
  if (!vault) return;
  const category = await pick(
    [
      { id: "api-credential" as const, label: "API Credential" },
      { id: "password" as const, label: "Password" },
    ],
    (k) => ({ label: k.label }),
    "Category",
  );
  if (!category) return;
  const version = doc.version;
  const { item, reference } = await progress("saving…", () => c.createSecret({ title, vault: vault.id, category: category.id, value }));
  let replaced = false;
  if (doc.version === version && doc.getText(range) === value) {
    const edit = new vscode.WorkspaceEdit();
    edit.replace(doc.uri, range, referenceText(reference, doc.lineAt(range.start.line).text.slice(0, range.start.character)));
    replaced = await vscode.workspace.applyEdit(edit);
  }
  if (replaced) {
    void vscode.window.showInformationMessage(`OpenPassword: saved "${item.title}" and replaced the value with its reference. If the value was ever committed or shared, change it.`);
  } else if ((await vscode.window.showWarningMessage(`OpenPassword: saved "${item.title}", but the file changed, so nothing was replaced.`, "Copy Reference")) === "Copy Reference") {
    await vscode.env.clipboard.writeText(reference);
  }
});

// ───────────────────────────── environments ─────────────────────────────

async function pickEnvironment(c: Client): Promise<EnvironmentMeta | undefined> {
  const list = await progress("listing environments…", () => c.environments());
  if (!list.length) {
    void vscode.window.showInformationMessage('OpenPassword: there are no environments. Create one with "opw environment create".');
    return undefined;
  }
  return pick(list, (e) => ({ label: e.name, description: e.vault.name ?? e.vault.id, detail: e.variables.join(", ") || "no variables" }), "Environment");
}

const workingFolder = () => vscode.workspace.workspaceFolders?.[0]?.uri;

/** A terminal whose shell has the environment's variables: `opw run` starts it, so the values never pass through here. */
function openTerminal(c: Client, environment: EnvironmentMeta) {
  const opw = locate();
  const shell = vscode.env.shell || process.env.SHELL || (process.platform === "win32" ? "cmd.exe" : "/bin/sh");
  const terminal = vscode.window.createTerminal({
    name: `opw: ${environment.name}`,
    shellPath: opw.file,
    // --no-masking: masking needs pipes, and an interactive shell needs the terminal itself
    shellArgs: [...opw.pre, ...c.globals, "run", "--no-masking", `--environment=${environment.id}`, "--", shell],
    env: opw.env,
    cwd: workingFolder(),
    // not restored after a restart, when the session may be gone
    isTransient: true,
  });
  terminal.show();
}

async function runTask(c: Client, environment: EnvironmentMeta) {
  const tasks = (await vscode.tasks.fetchTasks()).filter((t) => t.execution instanceof vscode.ProcessExecution || t.execution instanceof vscode.ShellExecution);
  if (!tasks.length) return void vscode.window.showInformationMessage("OpenPassword: this workspace has no tasks to run.");
  const task = await pick(tasks, (t) => ({ label: t.name, description: t.source }), `Run which task with "${environment.name}"?`);
  if (!task) return;
  const execution = task.execution as vscode.ProcessExecution | vscode.ShellExecution;
  const opw = locate();
  const inner = commandOf(execution, vscode.env.shell || "/bin/sh");
  const env: Record<string, string> = {};
  for (const [k, v] of Object.entries(execution.options?.env ?? {})) if (typeof v === "string") env[k] = v;
  const wrapped = new vscode.Task(
    { type: "opw", task: task.name, environment: environment.id },
    task.scope ?? vscode.TaskScope.Workspace,
    `${task.name} (${environment.name})`,
    "opw",
    // output stays masked
    new vscode.ProcessExecution(opw.file, [...opw.pre, ...c.globals, "run", `--environment=${environment.id}`, "--", ...inner], { cwd: execution.options?.cwd, env: { ...env, ...opw.env } }),
    task.problemMatchers,
  );
  await vscode.tasks.executeTask(wrapped);
}

const runWithEnvironment = command(async () => {
  const c = client();
  const environment = await pickEnvironment(c);
  if (!environment) return;
  const how = await pick(
    [
      { id: "terminal", label: "New terminal" },
      { id: "task", label: "Run a task" },
    ],
    (h) => ({ label: h.label }),
    `Use "${environment.name}" in…`,
  );
  if (how?.id === "terminal") openTerminal(c, environment);
  else if (how?.id === "task") await runTask(c, environment);
});

const listEnvironments = command(async () => {
  const c = client();
  const environment = await pickEnvironment(c);
  if (!environment) return;
  const name = await pick(environment.variables, (v) => ({ label: v }), `Variables of "${environment.name}": copy a reference`);
  if (!name) return;
  const item = await progress("reading the environment…", () => c.item(environment.id, environment.vault.id));
  const reference = item.fields.find((f) => f.label === name)?.reference;
  if (!reference) return;
  await vscode.env.clipboard.writeText(referenceText(reference, ""));
  vscode.window.setStatusBarMessage(`OpenPassword: copied the reference to ${name}.`, 5000);
});

const signIn = command(async () => {
  const c = client();
  const opw = locate();
  // opw asks for the password itself, in the terminal; the extension never sees it
  const terminal = vscode.window.createTerminal({ name: "opw sign-in", shellPath: opw.file, shellArgs: [...opw.pre, ...c.globals, "signin", "--keychain"], env: opw.env, isTransient: true });
  terminal.show();
});

// ───────────────────────────── warnings ─────────────────────────────

const actions: vscode.CodeActionProvider = {
  provideCodeActions(doc, _range, context) {
    return context.diagnostics
      .filter((d) => d.source === SOURCE)
      .map((d) => {
        const action = new vscode.CodeAction("Save in OpenPassword and replace with a reference", vscode.CodeActionKind.QuickFix);
        action.command = { title: action.title, command: "openpassword.saveSelection", arguments: [doc.uri, d.range] };
        action.diagnostics = [d];
        return action;
      });
  },
};

function check(doc: vscode.TextDocument, into: vscode.DiagnosticCollection) {
  if (!SCHEMES.some((s) => s.scheme === doc.uri.scheme)) return;
  if (!vscode.workspace.getConfiguration("openpassword", doc.uri).get("secretWarnings", true)) return into.delete(doc.uri);
  into.set(
    doc.uri,
    findSecrets(doc.getText(), { config: isConfigFile(doc.fileName, doc.languageId) }).map((f) => {
      // the message never repeats the value
      const d = new vscode.Diagnostic(new vscode.Range(doc.positionAt(f.start), doc.positionAt(f.end)), `Possible ${f.kind} in plain text. Keep it in OpenPassword and use an opw:// reference.`, vscode.DiagnosticSeverity.Warning);
      d.source = SOURCE;
      return d;
    }),
  );
}

export function activate(context: vscode.ExtensionContext) {
  const warnings = vscode.languages.createDiagnosticCollection("openpassword");
  const pending = new Map<string, ReturnType<typeof setTimeout>>();
  const later = (doc: vscode.TextDocument) => {
    const key = doc.uri.toString();
    clearTimeout(pending.get(key));
    pending.set(
      key,
      setTimeout(() => {
        pending.delete(key);
        check(doc, warnings);
      }, 400),
    );
  };
  const checkAll = () => vscode.workspace.textDocuments.forEach((d) => check(d, warnings));
  context.subscriptions.push(
    warnings,
    { dispose: () => pending.forEach(clearTimeout) },
    vscode.workspace.onDidOpenTextDocument((d) => check(d, warnings)),
    vscode.workspace.onDidChangeTextDocument((e) => later(e.document)),
    vscode.workspace.onDidCloseTextDocument((d) => warnings.delete(d.uri)),
    vscode.workspace.onDidChangeConfiguration((e) => {
      if (!e.affectsConfiguration("openpassword")) return;
      hoverCache.clear();
      checkAll();
    }),
    vscode.languages.registerHoverProvider(SCHEMES, hovers),
    vscode.languages.registerCodeLensProvider(SCHEMES, lenses),
    vscode.languages.registerCodeActionsProvider(SCHEMES, actions, { providedCodeActionKinds: [vscode.CodeActionKind.QuickFix] }),
    vscode.commands.registerCommand("openpassword.peekReference", peek),
    vscode.commands.registerCommand("openpassword.copyReference", copy),
    vscode.commands.registerCommand("openpassword.insertReference", insert),
    vscode.commands.registerCommand("openpassword.saveSelection", save),
    vscode.commands.registerCommand("openpassword.listEnvironments", listEnvironments),
    vscode.commands.registerCommand("openpassword.runWithEnvironment", runWithEnvironment),
    vscode.commands.registerCommand("openpassword.signIn", signIn),
  );
  checkAll();
}

export async function deactivate() {
  clearTimeout(clipboardTimer);
  hoverCache.clear();
  await clearClipboard?.();
}
