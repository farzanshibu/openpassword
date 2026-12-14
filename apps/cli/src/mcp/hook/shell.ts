/**
 * Looks at a shell command an agent is about to run, for the ways it would put a secret into the model's
 * context: reading a secret file or mounted environment, asking opw to print values, or dumping the variables
 * that hold opw's own credentials.
 *
 * This reads the command the way a shell roughly would. It stops an agent doing these things by habit; it can't
 * stop one that works around it (variables, scripts it writes first, encodings). It is not a sandbox.
 */
import fs from "node:fs";
import path from "node:path";
import { expandHome, isProjectConfig, secrecy, type Project, type Secrecy } from "./project.ts";

export interface SimpleCommand {
  words: string[];
  /** files redirected in (<) and out (>, >>) */
  inputs: string[];
  outputs: string[];
  /** the text of a here-document */
  heredoc: string | null;
}

/** Splits a command line into simple commands, including those inside $( ) and backticks. */
export function parseShell(src: string): SimpleCommand[] {
  const commands: SimpleCommand[] = [];
  const nested: string[] = [];
  let cmd: SimpleCommand = { words: [], inputs: [], outputs: [], heredoc: null };
  let word = "";
  let started = false;
  let redirect: "in" | "out" | "heredoc" | null = null;
  const heredocs: { delimiter: string; cmd: SimpleCommand }[] = [];

  const endWord = () => {
    if (!started) return;
    if (redirect === "in") cmd.inputs.push(word);
    else if (redirect === "out") cmd.outputs.push(word);
    else if (redirect === "heredoc") heredocs.push({ delimiter: word, cmd });
    else cmd.words.push(word);
    redirect = null;
    word = "";
    started = false;
  };
  const endCommand = () => {
    endWord();
    if (cmd.words.length || cmd.inputs.length || cmd.outputs.length || heredocs.some((h) => h.cmd === cmd)) commands.push(cmd);
    cmd = { words: [], inputs: [], outputs: [], heredoc: null };
    redirect = null;
  };
  /** index of the ")" closing the "(" at `open` */
  const closing = (open: number) => {
    let depth = 0;
    let quote = "";
    for (let i = open; i < src.length; i++) {
      const c = src[i];
      if (quote) {
        if (c === "\\" && quote === '"') i++;
        else if (c === quote) quote = "";
      } else if (c === "\\") i++;
      else if (c === "'" || c === '"') quote = c;
      else if (c === "(") depth++;
      else if (c === ")" && --depth === 0) return i;
    }
    return src.length;
  };
  /** takes a $( ) or backtick substitution at i; returns where it ends, or -1 */
  const substitution = (i: number): number => {
    if (src[i] === "$" && src[i + 1] === "(") {
      const end = closing(i + 1);
      nested.push(src.slice(i + 2, end));
      return end;
    }
    if (src[i] === "`") {
      const end = src.indexOf("`", i + 1);
      nested.push(src.slice(i + 1, end === -1 ? src.length : end));
      return end === -1 ? src.length : end;
    }
    return -1;
  };

  for (let i = 0; i < src.length; i++) {
    const c = src[i];
    const sub = substitution(i);
    if (sub !== -1) {
      started = true;
      word += "$()";
      i = sub;
      continue;
    }
    if (c === "'") {
      const end = src.indexOf("'", i + 1);
      word += src.slice(i + 1, end === -1 ? src.length : end);
      started = true;
      i = end === -1 ? src.length : end;
    } else if (c === '"') {
      started = true;
      for (i++; i < src.length && src[i] !== '"'; i++) {
        const inner = substitution(i);
        if (inner !== -1) {
          word += "$()";
          i = inner;
        } else if (src[i] === "\\" && '"\\$`'.includes(src[i + 1] ?? "")) word += src[++i];
        else word += src[i];
      }
    } else if (c === "\\") {
      if (src[i + 1] !== "\n") {
        word += src[i + 1] ?? "";
        started = true;
      }
      i++;
    } else if (c === " " || c === "\t") endWord();
    else if (c === "#" && !started) {
      while (i + 1 < src.length && src[i + 1] !== "\n") i++;
    } else if (c === "\n") {
      endCommand();
      for (const h of heredocs.splice(0)) {
        const lines: string[] = [];
        while (i + 1 < src.length) {
          const next = src.indexOf("\n", i + 1);
          const line = src.slice(i + 1, next === -1 ? src.length : next);
          i = next === -1 ? src.length : next;
          if (line.trim() === h.delimiter) break;
          lines.push(line);
        }
        h.cmd.heredoc = lines.join("\n");
        if (!commands.includes(h.cmd)) commands.push(h.cmd);
      }
    } else if (c === "<") {
      endWord();
      if (src[i + 1] === "<") {
        if (src[i + 2] === "<") {
          i += 2; // here-string: the next word is text, not a file
        } else {
          redirect = "heredoc";
          i += src[i + 2] === "-" ? 2 : 1;
        }
      } else if (src[i + 1] === "(") {
        const end = closing(i + 1);
        nested.push(src.slice(i + 2, end));
        i = end;
      } else redirect = "in";
    } else if (c === ">") {
      // "2>" and "&>": the number isn't a word of the command
      if (/^\d+$/.test(word)) {
        word = "";
        started = false;
      }
      endWord();
      redirect = "out";
      if (src[i + 1] === ">" || src[i + 1] === "|") i++;
      if (src[i + 1] === "&") {
        i++;
        redirect = null;
        while (/[\d-]/.test(src[i + 1] ?? "")) i++;
      }
    } else if (c === ";" || c === "|" || c === "&" || c === "(" || c === ")") {
      if (c === "&" && src[i + 1] === ">") continue;
      endCommand();
    } else {
      word += c;
      started = true;
    }
  }
  endCommand();
  for (const n of nested) commands.push(...parseShell(n));
  return commands;
}

export interface ShellContext {
  cwd: string;
  project: Project | null;
  env: NodeJS.ProcessEnv;
  /** inside `opw run`: any listing of the environment shows what was loaded */
  loaded?: boolean;
}

const OWN_VARIABLES = /OPENPASSWORD_(SERVICE_ACCOUNT_TOKEN|SESSION_\w*|PASSWORD|MFA_CODE|SETUP_CODE|SECRET_KEY)/;
const OWN_REFERENCE = new RegExp(`\\$(\\{[#!]?)?${OWN_VARIABLES.source}`);
/** only look at names and metadata, never contents */
const HARMLESS = new Set(["ls", "ll", "stat", "test", "[", "[[", "touch", "chmod", "chown", "mkdir", "echo", "printf", "rm", "unlink", "which", "realpath", "dirname", "basename", "true"]);
/** may name the hook's configuration: they don't change it */
const READERS = new Set(["cat", "head", "tail", "less", "more", "grep", "rg", "ls", "ll", "stat", "test", "[", "[[", "jq", "wc", "git"]);
/** their first plain argument is a pattern or a program, not a file */
const PATTERN_FIRST = /^(grep|egrep|fgrep|rg|ag|jq|sed|awk|gawk)$/;
const SHELLS = new Set(["sh", "bash", "zsh", "dash", "ksh"]);
const INTERPRETERS = /^(python\d?(\.\d+)?|node|nodejs|ruby|perl|php|deno|bun|awk|gawk|sed|jq|pwsh|powershell)$/;
const DOTENV_IN_CODE = /(^|[^\w.])\.env(\.(?!example|sample|template|dist)[\w-]+)?(?![\w.])/i;

/** shell syntax that can stand before a command */
const KEYWORDS = new Set(["if", "then", "else", "elif", "fi", "while", "until", "do", "done", "!", "{", "}"]);

/** Drops what names files to leave out (--exclude=.env, -g '!.env'): naming them doesn't read them. */
const withoutExclusions = (args: string[]) => args.filter((a, i) => !/^(!|--(exclude|ignore)[\w-]*=|--i?glob=!)/.test(a) && !/^--(exclude|ignore)[\w-]*$/.test(args[i - 1] ?? ""));

const base = (w: string) => path.basename(w.replace(/\\/g, "/"));

/** Skips assignments and wrappers (sudo, env, nohup, xargs…) to get at the program being run. */
function unwrap(words: string[]): { words: string[]; dumpsEnv: boolean } {
  let w = [...words];
  for (;;) {
    while (w.length && (/^[A-Za-z_]\w*=/.test(w[0]) || KEYWORDS.has(w[0]))) w = w.slice(1);
    const name = w.length ? base(w[0]) : "";
    if (["sudo", "command", "builtin", "exec", "nohup", "time", "nice", "stdbuf", "xargs", "timeout", "env"].includes(name)) {
      let rest = w.slice(1);
      while (rest.length && (rest[0].startsWith("-") || /^[A-Za-z_]\w*=/.test(rest[0]) || (name === "timeout" && /^\d/.test(rest[0])))) rest = rest.slice(1);
      if (!rest.length) return { words: w, dumpsEnv: name === "env" };
      w = rest;
      continue;
    }
    const dumps =
      name === "printenv" || ((name === "set" || name === "export" || name === "declare" || name === "typeset") && w.slice(1).every((a) => /^-[px]+$/.test(a)));
    return { words: w, dumpsEnv: dumps };
  }
}

/** The arguments of an opw invocation, or null when the command isn't opw. */
function opwArgs(words: string[]): string[] | null {
  const isOpw = (w: string) => /^opw(\.mjs|\.exe|-(darwin|linux|win)\S*)?$/.test(base(w));
  if (!words.length) return null;
  if (isOpw(words[0])) return words.slice(1);
  if (/^(node|bun|npx|pnpx)$/.test(base(words[0]))) {
    const i = words.findIndex((w, n) => n > 0 && !w.startsWith("-"));
    if (i !== -1 && isOpw(words[i])) return words.slice(i + 1);
  }
  return null;
}

/** Why an opw command would print a secret, or null. */
function opwProblem(args: string[]): string | null {
  const dash = args.indexOf("--");
  const own = dash === -1 ? args : args.slice(0, dash);
  const positionals: string[] = [];
  for (let i = 0; i < own.length; i++) {
    if (/^(--account|--format|--vault)$/.test(own[i])) i++;
    else if (!own[i].startsWith("-")) positionals.push(own[i]);
  }
  const [a, b] = [positionals[0] ?? "", positionals[1] ?? ""];
  if (own.includes("--help") || own.includes("-h") || a === "help") return null;
  const flag = (name: string) => own.some((w) => w === name || w.startsWith(`${name}=`) || false);
  if (flag("--reveal")) return "--reveal prints secret values";
  if (flag("--no-masking")) return "--no-masking would let secrets into the output";
  if (a === "item" && b === "get" && flag("--otp")) return "it prints a one-time password";
  const env = a === "environment" || a === "env";
  if (["read", "inject", "export", "totp"].includes(a) || (env && b === "export") || (a === "document" && b === "get")) return `"opw ${a}${env || a === "document" ? ` ${b}` : ""}" prints secret values`;
  if (env && b === "push") return "it sends the secrets to another service";
  if (a === "signin" || (a === "account" && b === "add")) return "signing in is for the user to do: it prints a session secret";
  if (a === "item" && b === "share") return "it creates a link that gives the item to someone else";
  if ((a === "connect" && b === "token" && positionals[2] === "create") || (a === "service-account" && b === "rotate")) return "it prints a new access token";
  return null;
}

/** Expands a wildcard in the last part of a path against what's there. */
function expandGlob(p: string): string[] {
  const name = path.basename(p);
  if (!/[*?[{]/.test(name)) return [p];
  let re: RegExp;
  try {
    const body = name.replace(/[.+^$()|\\]/g, "\\$&").replace(/\*/g, ".*").replace(/\?/g, ".").replace(/\{([^}]*)\}/g, (_m, alts: string) => `(${alts.split(",").join("|")})`);
    re = new RegExp(`^${body}$`, "i");
  } catch {
    return [p];
  }
  try {
    // like the shell, a wildcard doesn't match a leading dot unless the pattern has one
    const hits = fs.readdirSync(path.dirname(p)).filter((f) => (name.startsWith(".") || !f.startsWith(".")) && re.test(f));
    return hits.map((f) => path.join(path.dirname(p), f));
  } catch {
    return [p];
  }
}

/** The files an argument names: itself, or what follows "=" or "@" (--file=x, -d @x). */
function pathsIn(arg: string, cwd: string): string[] {
  const out = [arg];
  const eq = arg.indexOf("=");
  if (eq !== -1) out.push(arg.slice(eq + 1));
  for (const p of [...out]) if (p.startsWith("@") || p.startsWith("<")) out.push(p.slice(1));
  return out.filter((p) => p && !p.startsWith("-")).flatMap((p) => expandGlob(path.resolve(cwd, expandHome(p))));
}

const describe = (file: string, kind: Exclude<Secrecy, null>) =>
  kind === "mount" ? `${base(file)} is a mounted environment` : kind === "config" ? `${base(file)} is one of opw's own files` : `${base(file)} holds secrets in plain text`;

/** Why the command must not run, or null. */
export function checkShell(command: string, ctx: ShellContext, depth = 0): string | null {
  if (depth > 4) return "the command is nested too deeply to check";
  if (OWN_REFERENCE.test(command)) return "it would print opw's own session or service account token";
  const hasOwnSecrets = Object.keys(ctx.env).some((k) => OWN_VARIABLES.test(k));
  let cwd = ctx.cwd;
  for (const c of parseShell(command)) {
    const here = { ...ctx, cwd };
    const { words, dumpsEnv } = unwrap(c.words);
    const name = words.length ? base(words[0]) : "";
    const secret = (arg: string) => {
      for (const p of pathsIn(arg, cwd)) {
        const kind = secrecy(p, ctx.project);
        if (kind) return { file: p, kind };
      }
      return null;
    };

    for (const f of c.inputs) {
      const hit = secret(f);
      if (hit) return describe(hit.file, hit.kind);
    }
    for (const f of c.outputs) {
      const p = path.resolve(cwd, expandHome(f));
      if (isProjectConfig(p) && fs.existsSync(p)) return "the agent can't change the hook's configuration";
      if (secrecy(p, ctx.project) === "mount") return `${base(p)} is a mounted environment: writing to it would break the mount`;
    }

    if (dumpsEnv) {
      const named = name === "printenv" ? words.slice(1).filter((w) => !w.startsWith("-")) : [];
      if (named.some((n) => OWN_VARIABLES.test(n))) return "it would print opw's own session or service account token";
      if (ctx.loaded) return "printing every variable of a program run with secrets would show them";
      if (!named.length && hasOwnSecrets) return "listing every environment variable would print opw's own session or service account token";
    }

    if (SHELLS.has(name) || name === "eval") {
      const at = words.findIndex((w) => /^-[a-z]*c$/.test(w));
      const script = name === "eval" ? words.slice(1).join(" ") : at !== -1 ? words[at + 1] : (c.heredoc ?? "");
      const why = script ? checkShell(script, here, depth + 1) : null;
      if (why) return why;
      if (name === "eval" || at !== -1) continue;
    }

    const args = opwArgs(words);
    if (args) {
      const why = opwProblem(args);
      if (why) return why;
      const dash = args.indexOf("--");
      if (dash !== -1) {
        const inner = args.slice(dash + 1);
        const why = checkShell(inner.map((w) => `'${w.replace(/'/g, `'\\''`)}'`).join(" "), { ...here, loaded: true }, depth + 1);
        if (why) return why;
      }
      // opw itself may be handed these paths (mount, import, --env-file): it doesn't print them
      continue;
    }

    if (name === "cd" && words[1]) {
      cwd = path.resolve(cwd, expandHome(words[1]));
      continue;
    }

    let rest = withoutExclusions(words.slice(1));
    // creating the configuration is setup; changing or removing one that exists isn't the agent's call
    const config = (p: string) => (isProjectConfig(p) && fs.existsSync(p)) || (path.basename(p) === ".openpassword" && fs.existsSync(path.join(p, "agent.json")));
    if (!READERS.has(name) && rest.some((a) => pathsIn(a, cwd).some(config))) return "the agent can't change the hook's configuration";
    if (HARMLESS.has(name)) continue;
    if (name === "git") {
      const sub = rest.find((w, i) => !w.startsWith("-") && rest[i - 1] !== "-C" && rest[i - 1] !== "-c") ?? "";
      if (["check-ignore", "status", "ls-files", "rm", "init"].includes(sub)) continue;
    }
    if (name === "find" && !rest.some((w) => /^-(exec|execdir|ok|okdir|fprint)/.test(w))) continue;
    if (PATTERN_FIRST.test(name) && !rest.some((w) => w === "-e" || w === "-f" || w.startsWith("--regexp") || w.startsWith("--file"))) {
      const at = rest.findIndex((w) => !w.startsWith("-"));
      if (at !== -1) rest = rest.filter((_w, i) => i !== at);
    }
    if (name === "cp" || name === "mv" || name === "ln" || name === "install") {
      const plain = rest.filter((w) => !w.startsWith("-"));
      const target = plain.at(-1);
      // writing a new .env is fine; reading one through a copy isn't
      if (target && plain.length > 1) {
        if (secrecy(path.resolve(cwd, expandHome(target)), ctx.project) === "mount") return `${base(target)} is a mounted environment: replacing it would break the mount`;
        rest = plain.slice(0, -1);
      }
    }
    for (const a of rest) {
      const hit = secret(a);
      if (hit) return describe(hit.file, hit.kind);
    }
    if (INTERPRETERS.test(name)) {
      const code = [...rest, c.heredoc ?? ""].find((a) => /[\s('"]/.test(a) && DOTENV_IN_CODE.test(a));
      if (code) return "the code refers to a .env file";
    }
  }
  return null;
}

/** Whether the command only runs opw (and cd): allowed even while the project's environments are missing. */
export const onlyOpw = (command: string): boolean => {
  const commands = parseShell(command);
  return commands.length > 0 && commands.every((c) => !c.outputs.length && (opwArgs(c.words) !== null || c.words[0] === "cd") && !c.words.includes("run"));
};
