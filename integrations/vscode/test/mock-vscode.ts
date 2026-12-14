/**
 * Just enough of the VS Code API to run the built extension in Node. `ui` answers the prompts and records
 * everything the extension shows, so tests can look for values where none belong.
 */
import fs from "node:fs";
import Module, { createRequire } from "node:module";
import path from "node:path";
import { fileURLToPath } from "node:url";

export class Position {
  line: number;
  character: number;
  constructor(line: number, character: number) {
    this.line = line;
    this.character = character;
  }
}
export class Range {
  start: Position;
  end: Position;
  constructor(start: Position, end: Position) {
    this.start = start;
    this.end = end;
  }
  get isEmpty() {
    return this.start.line === this.end.line && this.start.character === this.end.character;
  }
}
export class Selection extends Range {
  get active() {
    return this.end;
  }
}

export class Uri {
  scheme = "file";
  fsPath: string;
  path: string;
  constructor(p: string) {
    this.fsPath = this.path = p;
  }
  static file(p: string) {
    return new Uri(p);
  }
  toString() {
    return `file://${this.path}`;
  }
}

export class Document {
  version = 1;
  uri: Uri;
  text: string;
  languageId: string;
  constructor(file: string, text: string, languageId = "plaintext") {
    this.uri = new Uri(file);
    this.text = text;
    this.languageId = languageId;
  }
  get fileName() {
    return this.uri.fsPath;
  }
  offsetAt(p: Position) {
    return this.text.split("\n").slice(0, p.line).reduce((n, l) => n + l.length + 1, 0) + p.character;
  }
  positionAt(offset: number) {
    const lines = this.text.slice(0, offset).split("\n");
    return new Position(lines.length - 1, lines.at(-1)!.length);
  }
  getText(r?: Range) {
    return r ? this.text.slice(this.offsetAt(r.start), this.offsetAt(r.end)) : this.text;
  }
  lineAt(line: number) {
    return { text: this.text.split("\n")[line] };
  }
  /** a selection around the first occurrence of `part` */
  select(part: string) {
    const at = this.text.indexOf(part);
    return new Selection(this.positionAt(at), this.positionAt(at + part.length));
  }
  replace(r: Range, s: string) {
    this.text = this.text.slice(0, this.offsetAt(r.start)) + s + this.text.slice(this.offsetAt(r.end));
    this.version++;
  }
}

export class MarkdownString {
  value = "";
  isTrusted: unknown;
  appendText(s: string) {
    this.value += s.replace(/[\\`*_{}[\]()#+\-!<>]/g, "\\$&");
    return this;
  }
  appendMarkdown(s: string) {
    this.value += s;
    return this;
  }
}
export class Hover {
  contents: MarkdownString;
  range: Range;
  constructor(contents: MarkdownString, range: Range) {
    this.contents = contents;
    this.range = range;
  }
}
export class CodeLens {
  range: Range;
  command: { title: string; command: string; arguments: unknown[] };
  constructor(range: Range, command: CodeLens["command"]) {
    this.range = range;
    this.command = command;
  }
}
export class Diagnostic {
  source?: string;
  range: Range;
  message: string;
  severity: number;
  constructor(range: Range, message: string, severity: number) {
    this.range = range;
    this.message = message;
    this.severity = severity;
  }
}
export class CodeAction {
  command?: { command: string; arguments: unknown[] };
  diagnostics?: Diagnostic[];
  title: string;
  kind: unknown;
  constructor(title: string, kind: unknown) {
    this.title = title;
    this.kind = kind;
  }
}
export class WorkspaceEdit {
  edits: [Uri, Range, string][] = [];
  replace(uri: Uri, range: Range, text: string) {
    this.edits.push([uri, range, text]);
  }
}
export class ProcessExecution {
  process: string;
  args: string[];
  options?: { cwd?: string; env?: Record<string, string> };
  constructor(process: string, args: string[], options?: ProcessExecution["options"]) {
    this.process = process;
    this.args = args;
    this.options = options;
  }
}
export class ShellExecution {
  commandLine?: string;
  command?: string;
  args?: string[];
  options?: { cwd?: string; env?: Record<string, string>; executable?: string; shellArgs?: string[] };
  constructor(a: string, b?: string[] | ShellExecution["options"], c?: ShellExecution["options"]) {
    if (Array.isArray(b)) {
      this.command = a;
      this.args = b;
      this.options = c;
    } else {
      this.commandLine = a;
      this.options = b;
    }
  }
}
export class Task {
  definition: Record<string, unknown>;
  scope: unknown;
  name: string;
  source: string;
  execution: ProcessExecution | ShellExecution;
  problemMatchers: string[];
  constructor(definition: Record<string, unknown>, scope: unknown, name: string, source: string, execution: ProcessExecution | ShellExecution, problemMatchers: string[] = []) {
    this.definition = definition;
    this.scope = scope;
    this.name = name;
    this.source = source;
    this.execution = execution;
    this.problemMatchers = problemMatchers;
  }
}

export interface Terminal {
  name: string;
  shellPath: string;
  shellArgs: string[];
  env: Record<string, string>;
  isTransient: boolean;
}

export const ui = {
  trusted: true,
  /** setting name → { globalValue, workspaceValue, defaultValue } */
  settings: {} as Record<string, { globalValue?: unknown; workspaceValue?: unknown; defaultValue?: unknown }>,
  folders: [] as string[],
  documents: [] as Document[],
  editor: null as null | { document: Document; selection: Selection },
  /** answers to quick picks, in order: the label of the item to choose */
  picks: [] as string[],
  inputs: [] as (string | undefined)[],
  /** button to press on the next message that offers it */
  buttons: [] as string[],
  messages: [] as { kind: string; message: string; detail?: string }[],
  status: [] as string[],
  offered: [] as unknown[],
  clipboard: "",
  terminals: [] as Terminal[],
  tasks: [] as Task[],
  executed: [] as Task[],
  commands: new Map<string, (...a: unknown[]) => unknown>(),
  diagnostics: new Map<string, Diagnostic[]>(),
  opened: null as null | ((d: Document) => void),
  hover: null as null | { provideHover(d: Document, p: Position): Promise<Hover | undefined> },
  lens: null as null | { provideCodeLenses(d: Document): CodeLens[] },
  actions: null as null | { provideCodeActions(d: Document, r: Range, c: { diagnostics: Diagnostic[] }): CodeAction[] },
};

const message = (kind: string) => async (text: string, ...rest: unknown[]) => {
  const options = typeof rest[0] === "object" ? (rest.shift() as { detail?: string }) : undefined;
  ui.messages.push({ kind, message: text, detail: options?.detail });
  const i = ui.buttons.findIndex((b) => rest.includes(b));
  return i === -1 ? undefined : ui.buttons.splice(i, 1)[0];
};
const noop = () => ({ dispose() {} });

export const api = {
  Position,
  Range,
  Selection,
  Uri,
  MarkdownString,
  Hover,
  CodeLens,
  Diagnostic,
  CodeAction,
  WorkspaceEdit,
  ProcessExecution,
  ShellExecution,
  Task,
  DiagnosticSeverity: { Error: 0, Warning: 1 },
  CodeActionKind: { QuickFix: "quickfix" },
  TaskScope: { Workspace: 2 },
  ProgressLocation: { Window: 10 },
  ShellQuoting: { Escape: 1, Strong: 2, Weak: 3 },
  window: {
    get activeTextEditor() {
      const e = ui.editor;
      return (
        e && {
          document: e.document,
          selection: e.selection,
          selections: [e.selection],
          edit: async (fn: (b: { replace(r: Range, s: string): void }) => void) => (fn({ replace: (r, s) => e.document.replace(r, s) }), true),
        }
      );
    },
    showInformationMessage: message("info"),
    showWarningMessage: message("warning"),
    showErrorMessage: message("error"),
    showQuickPick: async (items: { label: string }[]) => {
      ui.offered.push(items);
      const want = ui.picks.shift();
      if (want === undefined) return undefined;
      const hit = items.find((i) => i.label === want);
      if (!hit) throw new Error(`no choice "${want}" in: ${items.map((i) => i.label).join(", ")}`);
      return hit;
    },
    showInputBox: async (o: { value?: string }) => (ui.inputs.length ? ui.inputs.shift() : o.value),
    setStatusBarMessage: (s: string) => ui.status.push(s),
    withProgress: (_o: unknown, work: () => Promise<unknown>) => work(),
    createTerminal: (t: Terminal) => (ui.terminals.push(t), { show() {} }),
  },
  workspace: {
    get isTrusted() {
      return ui.trusted;
    },
    get workspaceFolders() {
      return ui.folders.map((f) => ({ uri: new Uri(f) }));
    },
    get textDocuments() {
      return ui.documents;
    },
    getConfiguration: () => ({
      inspect: (name: string) => ui.settings[name],
      get: (name: string, def: unknown) => ui.settings[name]?.workspaceValue ?? ui.settings[name]?.globalValue ?? def,
    }),
    openTextDocument: async (uri: Uri) => ui.documents.find((d) => d.uri.path === uri.path)!,
    applyEdit: async (e: WorkspaceEdit) => {
      for (const [uri, range, text] of e.edits) ui.documents.find((d) => d.uri.path === uri.path)!.replace(range, text);
      return true;
    },
    onDidOpenTextDocument: (fn: (d: Document) => void) => ((ui.opened = fn), noop()),
    onDidChangeTextDocument: noop,
    onDidCloseTextDocument: noop,
    onDidChangeConfiguration: noop,
  },
  languages: {
    createDiagnosticCollection: () => ({
      set: (u: Uri, d: Diagnostic[]) => ui.diagnostics.set(u.path, d),
      delete: (u: Uri) => ui.diagnostics.delete(u.path),
      dispose() {},
    }),
    registerHoverProvider: (_s: unknown, p: typeof ui.hover) => ((ui.hover = p), noop()),
    registerCodeLensProvider: (_s: unknown, p: typeof ui.lens) => ((ui.lens = p), noop()),
    registerCodeActionsProvider: (_s: unknown, p: typeof ui.actions) => ((ui.actions = p), noop()),
  },
  commands: {
    registerCommand: (name: string, fn: (...a: unknown[]) => unknown) => (ui.commands.set(name, fn), noop()),
    executeCommand: async (name: string, ...args: unknown[]) => ui.commands.get(name)?.(...args),
  },
  env: {
    shell: "/bin/sh",
    clipboard: { writeText: async (s: string) => void (ui.clipboard = s), readText: async () => ui.clipboard },
  },
  tasks: {
    fetchTasks: async () => ui.tasks,
    executeTask: async (t: Task) => void ui.executed.push(t),
  },
};

export function reset() {
  Object.assign(ui, { trusted: true, settings: {}, folders: [], documents: [], editor: null, picks: [], inputs: [], buttons: [], messages: [], status: [], offered: [], clipboard: "", terminals: [], tasks: [], executed: [] });
  ui.diagnostics.clear();
}

/** Opens a document in the mock editor, with the cursor or selection at `part`. */
export function open(file: string, text: string, part?: string, languageId?: string) {
  const doc = new Document(file, text, languageId);
  ui.documents.push(doc);
  ui.editor = { document: doc, selection: part ? doc.select(part) : new Selection(new Position(0, 0), new Position(0, 0)) };
  ui.opened?.(doc);
  return doc;
}

const bundle = path.join(path.dirname(fileURLToPath(import.meta.url)), "..", "dist", "extension.js");

/** Loads dist/extension.js (build it first) with this file in place of "vscode", and activates it. */
export async function activate(): Promise<{ deactivate(): Promise<void> }> {
  if (!fs.existsSync(bundle)) throw new Error("run `node build.mjs` first");
  const m = Module as unknown as { _load(request: string, ...rest: unknown[]): unknown };
  const load = m._load;
  m._load = (request, ...rest) => (request === "vscode" ? api : load(request, ...rest));
  const extension = createRequire(import.meta.url)(bundle);
  extension.activate({ subscriptions: [] });
  return extension;
}

export const run = async (name: string, ...args: unknown[]) => {
  await ui.commands.get(name)!(...args);
  // errors are shown without being awaited
  await new Promise((r) => setImmediate(r));
};
