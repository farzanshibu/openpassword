/**
 * Environments: named variables that programs read, kept as an item of category ENVIRONMENT. Each field's label is
 * a variable name and its value the value; "concealed" fields are secrets, "text" fields aren't. Being an item,
 * an environment is end-to-end encrypted, shared through its vault, keeps history, works offline and can be
 * referenced as `opw://<vault>/<environment>/<NAME>`.
 */
import { newId } from "./crypto.ts";
import type { Field, FieldType, ItemData } from "./types.ts";

export interface EnvVariable {
  name: string;
  value: string;
  /** hidden unless asked for */
  secret: boolean;
}

export const ENV_NAME_RE = /^[A-Za-z_][A-Za-z0-9_.-]*$/;

export const isEnvName = (name: string): boolean => ENV_NAME_RE.test(name);

const VARIABLE_TYPES = new Set<FieldType>(["text", "concealed", "multiline", "url", "email", "phone", "menu", "date", "monthYear", "otp", "sshKey"]);
const PUBLIC_TYPES = new Set<FieldType>(["text", "url", "email", "phone", "menu", "date", "monthYear"]);

const isVariable = (f: Field) => VARIABLE_TYPES.has(f.type) && isEnvName(f.label);

/** The environment's variables in the order they're shown. A name used twice counts once: the first one. */
export function environmentVariables(item: Pick<ItemData, "sections">): EnvVariable[] {
  const seen = new Set<string>();
  const out: EnvVariable[] = [];
  for (const section of item.sections) {
    for (const f of section.fields) {
      if (!isVariable(f) || seen.has(f.label)) continue;
      seen.add(f.label);
      out.push({ name: f.label, value: f.value, secret: !PUBLIC_TYPES.has(f.type) });
    }
  }
  return out;
}

/** Names → values, ready to merge into a process environment. */
export const environmentValues = (item: Pick<ItemData, "sections">): Record<string, string> =>
  Object.fromEntries(environmentVariables(item).map((v) => [v.name, v.value]));

export interface VariableInput {
  name: string;
  value: string;
  /** default: keep what the variable was, or secret for a new one */
  secret?: boolean;
}

/**
 * The item with these variables set: existing names are updated where they are, new ones are added at the end of
 * the first section. `replace` also removes every variable not listed (other fields, such as files, stay).
 */
export function setEnvironmentVariables<T extends ItemData>(item: T, vars: VariableInput[], o: { replace?: boolean } = {}): T {
  for (const v of vars) if (!isEnvName(v.name)) throw new Error(`Invalid variable name: ${v.name}`);
  const pending = new Map(vars.map((v) => [v.name, v]));
  const done = new Set<string>();
  const sections = item.sections.map((section) => ({
    ...section,
    fields: section.fields.flatMap((f): Field[] => {
      if (!isVariable(f)) return [f];
      const next = pending.get(f.label);
      if (next && !done.has(f.label)) {
        done.add(f.label);
        const type: FieldType = next.secret === undefined ? f.type : next.secret ? "concealed" : "text";
        return [{ ...f, type, value: next.value }];
      }
      // a second field with a name already set would be ignored anyway
      if (done.has(f.label)) return [];
      return o.replace ? [] : [f];
    }),
  }));
  const added: Field[] = [...pending.values()]
    .filter((v) => !done.has(v.name))
    .map((v) => ({ id: newId(), type: v.secret === false ? "text" : "concealed", label: v.name, value: v.value }));
  if (!sections.length) sections.push({ id: "main", title: "", fields: [] });
  sections[0] = { ...sections[0], fields: [...sections[0].fields, ...added] };
  return { ...item, sections };
}

export function removeEnvironmentVariables<T extends ItemData>(item: T, names: string[]): T {
  const gone = new Set(names);
  return { ...item, sections: item.sections.map((s) => ({ ...s, fields: s.fields.filter((f) => !(isVariable(f) && gone.has(f.label))) })) };
}

// ───────────────────────────── names that can run code ─────────────────────────────

/*
 * Names that change how programs run (which binary or library gets loaded, extra interpreter options, which
 * configuration or certificates are trusted). Whoever can edit a shared environment could run code wherever it's
 * loaded by setting one, so the tools that load environments into processes refuse them unless told otherwise.
 * Compared upper-case, because Windows environment names ignore case.
 */
const PROGRAM_NAMES = new Set(
  (
    "PATH PATHEXT HOME USERPROFILE APPDATA LOCALAPPDATA XDG_CONFIG_HOME SHELL COMSPEC SYSTEMROOT WINDIR PSMODULEPATH " +
    "IFS CDPATH GLOBIGNORE BASH_ENV SHELLOPTS BASHOPTS PS4 PROMPT_COMMAND ZDOTDIR " +
    "NODE_OPTIONS NODE_PATH NODE_REPL_EXTERNAL_MODULE NODE_EXTRA_CA_CERTS NODE_TLS_REJECT_UNAUTHORIZED NODE_V8_COVERAGE NODE_COMPILE_CACHE BUN_OPTIONS " +
    "NPM_CONFIG_SCRIPT_SHELL NPM_CONFIG_NODE_OPTIONS NPM_CONFIG_USERCONFIG NPM_CONFIG_GLOBALCONFIG " +
    "PYTHONPATH PYTHONHOME PYTHONSTARTUP PYTHONUSERBASE PYTHONWARNINGS PYTHONBREAKPOINT PYTHONINSPECT " +
    "PERL5LIB PERL5OPT PERLLIB PERL5DB RUBYLIB RUBYOPT GEM_HOME GEM_PATH BUNDLE_GEMFILE " +
    "JAVA_HOME JAVA_TOOL_OPTIONS _JAVA_OPTIONS JDK_JAVA_OPTIONS CLASSPATH MAVEN_OPTS GRADLE_OPTS SBT_OPTS ANT_OPTS " +
    "PHPRC PHP_INI_SCAN_DIR LUA_PATH LUA_CPATH LUA_INIT " +
    "GCONV_PATH GLIBC_TUNABLES LOCPATH HOSTALIASES OPENSSL_CONF OPENSSL_MODULES SSL_CERT_FILE SSL_CERT_DIR " +
    "GIT_SSH GIT_SSH_COMMAND GIT_EXEC_PATH GIT_ASKPASS SSH_ASKPASS GIT_EXTERNAL_DIFF GIT_PAGER GIT_EDITOR GIT_SEQUENCE_EDITOR GIT_TEMPLATE_DIR GIT_PROXY_COMMAND " +
    "DOTNET_STARTUP_HOOKS COR_ENABLE_PROFILING COR_PROFILER COR_PROFILER_PATH RUSTC_WRAPPER MAKEFLAGS GOFLAGS"
  ).split(" "),
);
const PROGRAM_PREFIXES = ["LD_", "DYLD_", "BASH_FUNC_", "GIT_CONFIG", "CORECLR_"];

export function changesHowProgramsRun(name: string): boolean {
  const u = name.toUpperCase();
  return PROGRAM_NAMES.has(u) || PROGRAM_PREFIXES.some((p) => u.startsWith(p));
}

// ───────────────────────────── .env files ─────────────────────────────

export class DotenvError extends Error {
  readonly line: number;
  constructor(message: string, line: number) {
    super(message);
    this.name = "DotenvError";
    this.line = line;
  }
}

/**
 * Parses a .env file:
 *
 *   # comment
 *   KEY=value                  unquoted: trimmed, " #…" starts a comment
 *   export KEY=value           "export " is ignored
 *   KEY="a \"quoted\"\nvalue"  double quotes: \n \r \t \" \\ escapes, may span lines
 *   KEY='literal $value'       single quotes: taken literally, may span lines
 *   KEY=                       empty
 */
export function parseDotenv(text: string): Record<string, string> {
  const out: Record<string, string> = {};
  const src = text.replace(/^\uFEFF/, "").replace(/\r\n?/g, "\n");
  let i = 0;
  let line = 1;
  const fail = (message: string) => new DotenvError(message, line);
  while (i < src.length) {
    // skip blank lines and comments
    const nl = src.indexOf("\n", i);
    const end = nl === -1 ? src.length : nl;
    const rawLine = src.slice(i, end);
    const trimmed = rawLine.trim();
    if (!trimmed || trimmed.startsWith("#")) {
      i = end + 1;
      line++;
      continue;
    }
    const m = /^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_.-]*)\s*=[^\S\n]*/.exec(rawLine);
    if (!m) throw fail(`expected KEY=value, got "${trimmed.slice(0, 40)}"`);
    const key = m[1];
    let j = i + m[0].length;
    const q = src[j];
    if (q === '"' || q === "'") {
      j++;
      let value = "";
      for (;;) {
        if (j >= src.length) throw fail(`unterminated ${q === '"' ? "double" : "single"}-quoted value for ${key}`);
        const ch = src[j];
        if (ch === q) {
          j++;
          break;
        }
        if (ch === "\n") line++;
        if (q === '"' && ch === "\\" && j + 1 < src.length) {
          const n = src[j + 1];
          value += n === "n" ? "\n" : n === "r" ? "\r" : n === "t" ? "\t" : n;
          j += 2;
          continue;
        }
        value += ch;
        j++;
      }
      // rest of the line may only hold a comment
      const lineEnd = src.indexOf("\n", j);
      const tail = src.slice(j, lineEnd === -1 ? src.length : lineEnd).trim();
      if (tail && !tail.startsWith("#")) throw fail(`unexpected text after the quoted value of ${key}`);
      out[key] = value;
      i = lineEnd === -1 ? src.length : lineEnd + 1;
      line++;
      continue;
    }
    const raw = src.slice(j, end);
    const hash = raw.search(/(^|\s)#/);
    out[key] = (hash === -1 ? raw : raw.slice(0, hash)).trim();
    i = end + 1;
    line++;
  }
  return out;
}

/** One `KEY=value` line per variable, quoted so parseDotenv (and the usual loaders) give the same value back. */
export function formatDotenv(vars: Pick<EnvVariable, "name" | "value">[]): string {
  return vars
    .map(({ name, value }) => {
      if (/^[A-Za-z0-9_./:@,+=-]*$/.test(value)) return `${name}=${value}\n`;
      // single quotes are literal (no $ expansion anywhere); they can't hold a quote or a carriage return
      if (!value.includes("'") && !value.includes("\r")) return `${name}='${value}'\n`;
      const escaped = value.replace(/\\/g, "\\\\").replace(/"/g, '\\"').replace(/\n/g, "\\n").replace(/\r/g, "\\r");
      return `${name}="${escaped}"\n`;
    })
    .join("");
}
