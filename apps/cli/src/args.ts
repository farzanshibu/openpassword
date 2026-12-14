/**
 * A small, dependency-free command-line parser driven by a command tree (see commands.ts).
 *
 *  - commands nest (`opw item template get`), and accept aliases (`ls` for `list`)
 *  - long flags: --flag, --flag=value, --flag value; booleans also accept --no-flag
 *  - short flags: -h, -o file, -o=file
 *  - flags with an optional value (--generate-password[=recipe]) only take a value with "="
 *  - list flags take comma-separated values and may repeat (--tags a,b --tags c)
 *  - "--" ends flag parsing; commands with `passthrough` get everything after it (opw run -- cmd …)
 *  - global flags work before or after the command
 */
import { usageError } from "./errors.ts";

export type FlagType = "boolean" | "string" | "number" | "list";

export interface FlagSpec {
  name: string;
  short?: string;
  type: FlagType;
  description: string;
  /** placeholder shown in help, e.g. "vault" → --vault <vault> */
  value?: string;
  /** string flag that may be given without a value: --flag (true) or --flag=value */
  optionalValue?: boolean;
  /** string flag that may repeat: collected into string[] */
  repeatable?: boolean;
  /** boolean that also accepts --no-<name> (stored as false) */
  negatable?: boolean;
  /** allowed values (checked, and listed in help and shell completion) */
  choices?: string[];
  aliases?: string[];
  hidden?: boolean;
}

export interface ArgSpec {
  name: string;
  description?: string;
  required?: boolean;
  variadic?: boolean;
}

export interface Invocation {
  command: CommandSpec;
  /** full command name, e.g. "item get" */
  path: string;
  flags: Record<string, unknown>;
  args: string[];
  /** everything after "--" (passthrough commands) */
  rest: string[];
}

export interface CommandSpec {
  name: string;
  aliases?: string[];
  summary: string;
  description?: string;
  /** usage line override (after "opw ") */
  usage?: string;
  args?: ArgSpec[];
  flags?: FlagSpec[];
  examples?: string[];
  commands?: CommandSpec[];
  passthrough?: boolean;
  hidden?: boolean;
  run?: (inv: Invocation) => Promise<number | void>;
}

export interface ParseResult {
  path: CommandSpec[];
  flags: Record<string, unknown>;
  args: string[];
  rest: string[];
  help: boolean;
}

/** Edit distance where swapping two neighbours counts as one edit ("itme" → "item"), for suggestions. */
export function distance(a: string, b: string): number {
  const d = Array.from({ length: a.length + 1 }, (_, i) => [i, ...Array(b.length).fill(0)]);
  for (let j = 1; j <= b.length; j++) d[0][j] = j;
  for (let i = 1; i <= a.length; i++)
    for (let j = 1; j <= b.length; j++) {
      d[i][j] = Math.min(d[i - 1][j] + 1, d[i][j - 1] + 1, d[i - 1][j - 1] + (a[i - 1] === b[j - 1] ? 0 : 1));
      if (i > 1 && j > 1 && a[i - 1] === b[j - 2] && a[i - 2] === b[j - 1]) d[i][j] = Math.min(d[i][j], d[i - 2][j - 2] + 1);
    }
  return d[a.length][b.length];
}

export function suggest(input: string, options: string[]): string | null {
  let best: string | null = null;
  let bestD = Infinity;
  for (const o of options) {
    const dd = distance(input, o);
    if (dd < bestD) {
      bestD = dd;
      best = o;
    }
  }
  return best && bestD <= Math.max(1, Math.floor(best.length / 3)) ? best : null;
}

export const commandName = (path: CommandSpec[]) => path.slice(1).map((c) => c.name).join(" ");
const display = (path: CommandSpec[]) => ["opw", ...path.slice(1).map((c) => c.name)].join(" ");

function findSub(cmd: CommandSpec, name: string): CommandSpec | undefined {
  return cmd.commands?.find((c) => c.name === name || c.aliases?.includes(name));
}

function findFlag(specs: FlagSpec[], name: string): FlagSpec | undefined {
  return specs.find((f) => f.name === name || f.aliases?.includes(name));
}

export function parseArgs(root: CommandSpec, argv: string[], globals: FlagSpec[]): ParseResult {
  const path: CommandSpec[] = [root];
  let cmd = root;
  const flags: Record<string, unknown> = {};
  const args: string[] = [];
  let rest: string[] = [];
  let help = false;

  const specs = () => [...(cmd.flags ?? []), ...globals];

  const setValue = (f: FlagSpec, raw: string, shown: string) => {
    if (f.type === "number") {
      const n = Number(raw);
      if (raw.trim() === "" || !Number.isFinite(n)) throw usageError(`${shown} needs a number, got "${raw}"`);
      flags[f.name] = n;
    } else if (f.type === "list") {
      const items = raw.split(",").map((s) => s.trim()).filter(Boolean);
      flags[f.name] = [...((flags[f.name] as string[]) ?? []), ...items];
    } else if (f.repeatable) {
      flags[f.name] = [...((flags[f.name] as string[]) ?? []), raw];
    } else {
      if (f.choices && !f.choices.includes(raw)) throw usageError(`${shown} must be one of: ${f.choices.join(", ")} (got "${raw}")`);
      flags[f.name] = raw;
    }
  };

  const unknownFlag = (shown: string): never => {
    const names = specs().flatMap((f) => ["--" + f.name, ...(f.aliases ?? []).map((a) => "--" + a)]);
    const s = suggest(shown, names);
    throw usageError(`unknown flag ${shown} for "${display(path)}"`, s ? `Did you mean ${s}? See "${display(path)} --help".` : `See "${display(path)} --help".`);
  };

  for (let i = 0; i < argv.length; i++) {
    const tok = argv[i];
    if (tok === "--") {
      rest = argv.slice(i + 1);
      break;
    }
    if (tok.startsWith("--") && tok.length > 2) {
      const eq = tok.indexOf("=");
      const name = eq === -1 ? tok.slice(2) : tok.slice(2, eq);
      const inline = eq === -1 ? undefined : tok.slice(eq + 1);
      if (name === "help") {
        help = true;
        continue;
      }
      let f = findFlag(specs(), name);
      let negated = false;
      if (!f && name.startsWith("no-")) {
        const pos = findFlag(specs(), name.slice(3));
        if (pos?.type === "boolean" && pos.negatable) {
          f = pos;
          negated = true;
        }
      }
      if (!f) unknownFlag("--" + name);
      const spec = f as FlagSpec;
      if (spec.type === "boolean") {
        if (inline !== undefined) {
          if (!/^(true|false|1|0|yes|no)$/i.test(inline)) throw usageError(`--${name} doesn't take a value (got "${inline}")`);
          flags[spec.name] = /^(true|1|yes)$/i.test(inline) !== negated;
        } else flags[spec.name] = !negated;
        continue;
      }
      if (spec.optionalValue) {
        flags[spec.name] = inline ?? true;
        continue;
      }
      let value = inline;
      if (value === undefined) {
        if (i + 1 >= argv.length) throw usageError(`--${name} needs a value${spec.value ? ` (<${spec.value}>)` : ""}`);
        value = argv[++i];
      }
      setValue(spec, value, "--" + name);
      continue;
    }
    if (tok.startsWith("-") && tok.length > 1 && !/^-\d/.test(tok)) {
      // -abc: booleans; the last one may take a value (-o file, -o=file, -ofile)
      const body = tok.slice(1);
      for (let j = 0; j < body.length; j++) {
        const ch = body[j];
        if (ch === "h") {
          help = true;
          continue;
        }
        const f = specs().find((s) => s.short === ch);
        if (!f) unknownFlag("-" + ch);
        const spec = f as FlagSpec;
        if (spec.type === "boolean") {
          flags[spec.name] = true;
          continue;
        }
        let value: string | undefined = body.slice(j + 1).replace(/^=/, "");
        if (!value) {
          if (spec.optionalValue) {
            flags[spec.name] = true;
            break;
          }
          if (i + 1 >= argv.length) throw usageError(`-${ch} needs a value`);
          value = argv[++i];
        }
        setValue(spec, value, "-" + ch);
        break;
      }
      continue;
    }
    // positional: a subcommand while we're still walking the tree
    if (cmd.commands?.length && args.length === 0) {
      const sub = findSub(cmd, tok);
      if (sub) {
        cmd = sub;
        path.push(sub);
        continue;
      }
      if (!cmd.run) {
        if (help) {
          args.push(tok);
          continue;
        }
        const s = suggest(tok, cmd.commands.filter((c) => !c.hidden).map((c) => c.name));
        throw usageError(`unknown command "${tok}" for "${display(path)}"`, s ? `Did you mean "${display(path)} ${s}"?` : `Run "${display(path)} --help" for the list of commands.`);
      }
    }
    args.push(tok);
  }
  if (rest.length && !cmd.passthrough) {
    // "--" lets positionals start with "-" (e.g. an item called "-x")
    args.push(...rest);
    rest = [];
  }
  return { path, flags, args, rest, help };
}

/** Checks positional arguments against the spec (after --help was handled). */
export function checkArgs(path: CommandSpec[], args: string[]) {
  const cmd = path[path.length - 1];
  const spec = cmd.args ?? [];
  const required = spec.filter((a) => a.required).length;
  const variadic = spec.some((a) => a.variadic);
  if (args.length < required) {
    const missing = spec.filter((a) => a.required)[args.length];
    throw usageError(`"${display(path)}" needs <${missing.name}>`, `Usage: ${usageLine(path)}`);
  }
  if (!variadic && args.length > spec.length) {
    throw usageError(`too many arguments for "${display(path)}": ${args.slice(spec.length).map((a) => JSON.stringify(a)).join(" ")}`, `Usage: ${usageLine(path)}`);
  }
}

export function usageLine(path: CommandSpec[]): string {
  const cmd = path[path.length - 1];
  if (cmd.usage) return `opw ${cmd.usage}`;
  const parts = [display(path)];
  if (cmd.commands?.length && !cmd.run) parts.push("<command>");
  for (const a of cmd.args ?? []) {
    const n = a.variadic ? `${a.name}...` : a.name;
    parts.push(a.required ? `<${n}>` : `[<${n}>]`);
  }
  if ((cmd.flags ?? []).some((f) => !f.hidden)) parts.push("[flags]");
  if (cmd.passthrough) parts.push("-- <command> [args...]");
  return parts.join(" ");
}

function flagLines(specs: FlagSpec[]): string[] {
  const shown = specs.filter((f) => !f.hidden);
  const left = shown.map((f) => {
    const short = f.short ? `-${f.short}, ` : "    ";
    let long = `--${f.name}`;
    if (f.type === "boolean" && f.negatable) long = `--[no-]${f.name}`;
    if (f.type !== "boolean") {
      const v = f.value ?? (f.type === "list" ? "list" : f.type === "number" ? "n" : "value");
      long += f.optionalValue ? `[=<${v}>]` : ` <${v}>`;
    }
    return `  ${short}${long}`;
  });
  const w = Math.min(40, Math.max(...left.map((l) => l.length)) + 2);
  return shown.map((f, i) => {
    const desc = f.description + (f.choices && f.type === "string" ? ` (${f.choices.join("|")})` : "");
    return left[i].length + 1 > w ? `${left[i]}\n${" ".repeat(w)}${desc}` : left[i].padEnd(w) + desc;
  });
}

export function helpText(path: CommandSpec[], globals: FlagSpec[]): string {
  const cmd = path[path.length - 1];
  const lines: string[] = [];
  lines.push(cmd.description ?? cmd.summary, "");
  lines.push("Usage:", `  ${usageLine(path)}`);
  if (cmd.aliases?.length) lines.push("", "Aliases:", `  ${[cmd.name, ...cmd.aliases].join(", ")}`);
  const subs = (cmd.commands ?? []).filter((c) => !c.hidden);
  if (subs.length) {
    const w = Math.max(...subs.map((c) => c.name.length)) + 4;
    lines.push("", "Commands:", ...subs.map((c) => `  ${c.name.padEnd(w)}${c.summary}`));
  }
  const args = (cmd.args ?? []).filter((a) => a.description);
  if (args.length) {
    const w = Math.max(...args.map((a) => a.name.length)) + 6;
    lines.push("", "Arguments:", ...args.map((a) => `  ${`<${a.name}>`.padEnd(w)}${a.description}`));
  }
  if ((cmd.flags ?? []).some((f) => !f.hidden)) lines.push("", "Flags:", ...flagLines(cmd.flags ?? []));
  // a command's own flag (import/export --format) hides the global one of the same name
  const shown = globals.filter((g) => !(cmd.flags ?? []).some((f) => f.name === g.name));
  lines.push("", "Global flags:", ...flagLines([...shown, { name: "help", short: "h", type: "boolean", description: "Show help for a command" }]));
  if (cmd.examples?.length) lines.push("", "Examples:", ...cmd.examples.map((e) => (e.startsWith("#") || e === "" ? `  ${e}` : `  ${e}`)));
  if (subs.length) lines.push("", `Run "${display(path)} <command> --help" for more about a command.`);
  return lines.join("\n");
}

/** Every command path in the tree (for shell completion). */
export function walk(root: CommandSpec, visit: (path: CommandSpec[]) => void, path: CommandSpec[] = [root]) {
  visit(path);
  for (const c of root.commands ?? []) if (!c.hidden) walk(c, visit, [...path, c]);
}
