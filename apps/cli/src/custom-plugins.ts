/**
 * The user's own shell plugins: one JSON file each in <config>/plugins.d/<id>.json, written by "opw plugin create" or
 * by hand. A definition is data only: command names and environment variable names. It can't name a program to run,
 * arguments or values, and it is read only when it's a file of this user that nobody else can change. Variables that
 * make programs load or run code (PATH, LD_PRELOAD, NODE_OPTIONS…) are refused, because their values come from items,
 * which other people with access to a shared vault can edit.
 */
import { CATEGORY_MAP, type CategoryId } from "@openpassword/core";
import fs from "node:fs";
import path from "node:path";
import { configDir, configPath } from "./files.ts";
import { PLUGINS, type PluginDef, type PluginVar } from "./plugins.ts";

export const PLUGIN_DIR = () => configPath("plugins.d");
export const definitionFile = (id: string) => path.join(PLUGIN_DIR(), `${id}.json`);
const MAX_BYTES = 64 * 1024;

export const PLUGIN_ID = /^[a-z0-9][a-z0-9-]{0,39}$/;
/** a bare command name: it ends up in a shell alias, so nothing a shell would read as anything else */
export const COMMAND_NAME = /^[a-z0-9][a-z0-9._+-]{0,63}$/;
const ENV_NAME = /^[A-Za-z_][A-Za-z0-9_]{0,127}$/;
const FILE_NAME = /^[A-Za-z0-9_][A-Za-z0-9._-]{0,63}$/;

/** shells, shell words and basic tools an alias must not replace */
const RESERVED_COMMANDS = new Set(
  "opw sh bash zsh fish dash ksh csh tcsh pwsh powershell cmd sudo su doas env cd source eval exec command builtin alias unalias export unset set if then else elif fi for while until do done case esac function select time in test echo printf read exit return trap true false type which ls rm cp mv cat chmod chown nohup xargs".split(" "),
);

const RESERVED_ENV = new Set(
  (
    "PATH HOME SHELL IFS ENV BASH_ENV ZDOTDIR SHELLOPTS BASHOPTS PS4 CDPATH FPATH GLOBIGNORE PROMPT_COMMAND TERMINFO " +
    "NODE_OPTIONS NODE_PATH PYTHONPATH PYTHONHOME PYTHONSTARTUP PYTHONUSERBASE PYTHONINSPECT PYTHONWARNINGS PERL5LIB PERL5OPT PERL5DB PERLLIB RUBYOPT RUBYLIB GEM_HOME GEM_PATH BUNDLE_GEMFILE " +
    "CLASSPATH JAVA_HOME JAVA_TOOL_OPTIONS _JAVA_OPTIONS JDK_JAVA_OPTIONS DOTNET_STARTUP_HOOKS GCONV_PATH LOCPATH " +
    "EDITOR VISUAL PAGER MANPAGER BROWSER LESSOPEN LESSCLOSE PSQLRC XDG_CONFIG_HOME GOOGLE_EXTERNAL_ACCOUNT_ALLOW_EXECUTABLES " +
    "GIT_SSH GIT_EXEC_PATH GIT_TEMPLATE_DIR GIT_EXTERNAL_DIFF GIT_DIR " +
    "SYSTEMROOT WINDIR COMSPEC PATHEXT PSMODULEPATH APPDATA LOCALAPPDATA USERPROFILE"
  ).split(" "),
);
const RESERVED_PREFIXES = ["LD_", "DYLD_", "BASH_FUNC_", "GIT_CONFIG", "NPM_CONFIG_", "COR_", "CORECLR_", "OPENPASSWORD_", "OPW_"];
const RESERVED_SUFFIXES = ["_ASKPASS", "_COMMAND", "_EDITOR", "_PAGER", "_SHELL", "_OPTIONS", "_OPTS"];

export function reservedVariable(name: string): boolean {
  const n = name.toUpperCase();
  return RESERVED_ENV.has(n) || RESERVED_PREFIXES.some((p) => n.startsWith(p)) || RESERVED_SUFFIXES.some((s) => n.endsWith(s));
}

export class DefinitionError extends Error {}
const bad = (m: string): never => {
  throw new DefinitionError(m);
};

/** POSIX: owned by this user and writable by nobody else (Windows has no such bits: the profile folder is private). */
function checkPrivate(st: fs.Stats, what: string) {
  if (process.platform === "win32") return;
  if (st.uid !== process.getuid!()) bad(`${what} belongs to another user`);
  if (st.mode & 0o022) bad(`${what} can be changed by other users (chmod go-w)`);
}

/** Reads a definition file that only this user can have written. Symbolic links are refused. */
export function readTrustedFile(file: string): string {
  let fd: number;
  try {
    // O_NONBLOCK: a FIFO with that name must not hang the command
    fd = fs.openSync(file, fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW ?? 0) | (fs.constants.O_NONBLOCK ?? 0));
  } catch (e) {
    const code = (e as NodeJS.ErrnoException).code;
    return bad(code === "ENOENT" ? `${file} doesn't exist` : code === "ELOOP" ? `${file} is a symbolic link` : `${file} can't be read (${code})`);
  }
  try {
    const st = fs.fstatSync(fd);
    if (!st.isFile()) bad(`${file} isn't a regular file`);
    checkPrivate(st, file);
    if (st.size > MAX_BYTES) bad(`${file} is too large for a plugin definition`);
    return fs.readFileSync(fd, "utf8");
  } finally {
    fs.closeSync(fd);
  }
}

const object = (v: unknown, what: string, keys: string[]): Record<string, unknown> => {
  if (!v || typeof v !== "object" || Array.isArray(v)) bad(`${what} must be an object`);
  const extra = Object.keys(v as object).filter((k) => !keys.includes(k));
  if (extra.length) bad(`${what} has unknown ${extra.length === 1 ? "setting" : "settings"}: ${extra.join(", ")} (known: ${keys.join(", ")})`);
  return v as Record<string, unknown>;
};
const list = (v: unknown, what: string, max: number): unknown[] => {
  if (!Array.isArray(v) || !v.length || v.length > max) bad(`${what} must be a list of 1 to ${max}`);
  return v as unknown[];
};
/** text shown on the terminal: no control characters (they could rewrite what's on screen) */
const text = (v: unknown, what: string, max = 80): string => {
  if (typeof v !== "string" || !v.trim() || v.length > max || /[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/u.test(v)) bad(`${what} must be plain text of at most ${max} characters`);
  return (v as string).trim();
};
const flag = (v: unknown, what: string, def: boolean): boolean => (v === undefined ? def : typeof v === "boolean" ? v : bad(`${what} must be true or false`));

/** Checks a definition and turns it into a plugin. Anything it doesn't know is refused. */
export function parseDefinition(source: string): PluginDef {
  let json: unknown;
  try {
    json = JSON.parse(source);
  } catch (e) {
    bad(`not valid JSON (${(e as Error).message})`);
  }
  const d = object(json, "the definition", ["version", "id", "name", "executables", "vars", "category", "note"]);
  if (d.version !== 1) bad('"version" must be 1');
  const id = typeof d.id === "string" && PLUGIN_ID.test(d.id) ? d.id : bad('"id" must be lower-case letters, digits and dashes');
  const builtinNames = new Set(PLUGINS.flatMap((p) => [p.id, ...p.executables]));
  if (builtinNames.has(id)) bad(`"${id}" is used by a built-in plugin`);
  const executables = list(d.executables, '"executables"', 10).map((e) => {
    if (typeof e !== "string" || !COMMAND_NAME.test(e)) bad(`command ${JSON.stringify(e)} must be a command name in lower case, without a path or spaces`);
    const name = e as string;
    if (RESERVED_COMMANDS.has(name)) bad(`command "${name}" can't be used by a plugin`);
    if (builtinNames.has(name)) bad(`command "${name}" belongs to a built-in plugin`);
    return name;
  });
  if (new Set(executables).size !== executables.length) bad('"executables" lists a command twice');

  const seen = new Set<string>();
  const vars = list(d.vars, '"vars"', 32).map((raw, i): PluginVar => {
    const v = object(raw, `variable ${i + 1}`, ["env", "labels", "secret", "optional", "description", "file"]);
    const env = typeof v.env === "string" && ENV_NAME.test(v.env) ? v.env : bad(`variable ${i + 1}: "env" must be an environment variable name`);
    if (reservedVariable(env)) bad(`${env} can't be set by a plugin: programs use it to find or run code`);
    if (seen.has(env.toUpperCase())) bad(`${env} is listed twice`);
    seen.add(env.toUpperCase());
    const labels = list(v.labels, `${env}: "labels"`, 10).map((l) => text(l, `${env}: a label`));
    const file = v.file === undefined ? undefined : typeof v.file === "string" && FILE_NAME.test(v.file) ? v.file : bad(`${env}: "file" must be a file name (letters, digits, dot, dash, underscore)`);
    return {
      env,
      labels,
      secret: flag(v.secret, `${env}: "secret"`, true),
      ...(flag(v.optional, `${env}: "optional"`, false) ? { optional: true } : {}),
      description: v.description === undefined ? env : text(v.description, `${env}: "description"`, 200),
      ...(file ? { file } : {}),
    };
  });
  if (vars.every((v) => v.optional)) bad("at least one variable has to be required");

  const category = d.category === undefined ? "API_CREDENTIAL" : typeof d.category === "string" && Object.hasOwn(CATEGORY_MAP, d.category) ? (d.category as CategoryId) : bad(`"category" isn't an item category (e.g. API_CREDENTIAL, DATABASE, LOGIN)`);
  return {
    id,
    name: text(d.name, '"name"'),
    executables,
    category,
    vars,
    ...(d.note === undefined ? {} : { note: text(d.note, '"note"', 300) }),
  };
}

export interface Refused {
  id: string;
  file: string;
  reason: string;
}

/** The user's plugins, and the definitions that were refused (with why). */
export function loadCustomPlugins(): { plugins: PluginDef[]; refused: Refused[] } {
  const dir = PLUGIN_DIR();
  const plugins: PluginDef[] = [];
  const refused: Refused[] = [];
  let names: string[];
  try {
    names = fs.readdirSync(dir).filter((n) => n.endsWith(".json")).sort();
  } catch (e) {
    if ((e as NodeJS.ErrnoException).code !== "ENOENT") refused.push({ id: "plugins.d", file: dir, reason: (e as Error).message });
    return { plugins, refused };
  }
  if (!names.length) return { plugins, refused };
  try {
    // whoever can change these directories can swap the files in them
    checkPrivate(fs.statSync(configDir()), configDir());
    checkPrivate(fs.statSync(dir), dir);
  } catch (e) {
    return { plugins, refused: names.map((n) => ({ id: n.slice(0, -5), file: path.join(dir, n), reason: (e as Error).message })) };
  }
  for (const n of names) {
    const file = path.join(dir, n);
    const id = n.slice(0, -5);
    try {
      const p = parseDefinition(readTrustedFile(file));
      if (p.id !== id) bad(`the file has to be called ${p.id}.json (the plugin's id)`);
      const taken = plugins.find((o) => o.executables.some((e) => p.executables.includes(e) || e === p.id) || p.executables.includes(o.id));
      if (taken) bad(`it claims a command of your plugin "${taken.id}"`);
      plugins.push({ ...p, custom: file });
    } catch (e) {
      refused.push({ id, file, reason: (e as Error).message });
    }
  }
  return { plugins, refused };
}

/** The definition file's content for a plugin (what parseDefinition reads back). */
export function definitionJson(p: PluginDef): string {
  const { id, name, executables, category, vars, note } = p;
  return JSON.stringify({ version: 1, id, name, executables, category, vars, ...(note ? { note } : {}) }, null, 2) + "\n";
}
