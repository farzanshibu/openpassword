/**
 * Running the user's `opw`. Secret values only ever travel through stdin and stdout pipes, never through argv,
 * and nothing is written to logs or disk here.
 */
import { spawn } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

export interface Opw {
  /** the program to start */
  file: string;
  /** arguments that come first (the script, when opw is run with node) */
  pre: string[];
  env: Record<string, string>;
}

export class OpwError extends Error {
  readonly exitCode: number;
  readonly hint?: string;
  constructor(message: string, exitCode = 1, hint?: string) {
    super(message);
    this.exitCode = exitCode;
    this.hint = hint;
  }
}

/** opw's exit code for "not signed in" and "session expired" */
export const EXIT_AUTH = 3;

export interface FindOptions {
  env?: NodeJS.ProcessEnv;
  platform?: NodeJS.Platform;
  home?: string;
  /** folders a program is never taken from when searching: the open workspace */
  exclude?: string[];
}

const real = (p: string) => {
  try {
    return fs.realpathSync(p);
  } catch {
    return path.resolve(p);
  }
};
const within = (file: string, dir: string) => {
  const rel = path.relative(dir, file);
  return !rel.startsWith("..") && !path.isAbsolute(rel);
};
const isProgram = (p: string, platform: NodeJS.Platform) => {
  try {
    if (!fs.statSync(p).isFile()) return false;
    if (platform !== "win32" && !/\.[cm]?js$/i.test(p)) fs.accessSync(p, fs.constants.X_OK);
    return true;
  } catch {
    return false;
  }
};

/** Searches absolute PATH entries only, and never the workspace. */
function search(name: string, o: Required<FindOptions>, extra: string[] = []): string | null {
  const excluded = o.exclude.map(real);
  const dirs = [...(o.env.PATH ?? o.env.Path ?? "").split(o.platform === "win32" ? ";" : ":"), ...extra];
  for (const dir of dirs) {
    if (!path.isAbsolute(dir)) continue;
    const file = path.join(dir, o.platform === "win32" ? `${name}.exe` : name);
    if (!isProgram(file, o.platform)) continue;
    if (excluded.some((x) => within(file, x) || within(real(file), x))) continue;
    return file;
  }
  return null;
}

/** `configured` is the openpassword.opwPath setting from user (machine) settings only. */
export function findOpw(configured: string | undefined, options: FindOptions = {}): Opw {
  const o: Required<FindOptions> = { env: process.env, platform: process.platform, home: os.homedir(), exclude: [], ...options };
  let file: string | null;
  const set = configured?.trim();
  if (set) {
    file = set.startsWith("~/") ? path.join(o.home, set.slice(2)) : set;
    if (!path.isAbsolute(file)) throw new OpwError(`openpassword.opwPath must be an absolute path, not "${set}".`);
    if (!isProgram(file, o.platform)) throw new OpwError(`openpassword.opwPath: there's no program at ${file}.`);
  } else {
    // editors started from the desktop often have a short PATH
    const usual = o.platform === "win32" ? [] : ["/opt/homebrew/bin", "/usr/local/bin", path.join(o.home, ".local", "bin")];
    file = search("opw", o, usual);
    if (!file) throw new OpwError("Can't find opw. Install the OpenPassword CLI, or set openpassword.opwPath in your user settings.");
  }
  if (/\.(cmd|bat)$/i.test(file)) throw new OpwError("openpassword.opwPath must be opw.exe or opw.mjs, not a .cmd script.");
  if (!/\.[cm]?js$/i.test(real(file))) return { file, pre: [], env: {} };
  const node = search("node", o);
  return node ? { file: node, pre: [real(file)], env: {} } : { file: process.execPath, pre: [real(file)], env: { ELECTRON_RUN_AS_NODE: "1" } };
}

export interface RunOptions {
  /** written to opw's stdin; removed from any error message */
  input?: string;
  /** values that must not appear in an error message */
  secrets?: string[];
  timeoutMs?: number;
  env?: NodeJS.ProcessEnv;
}

const MAX_OUTPUT = 32 * 1024 * 1024;

function errorFrom(stderr: string, exit: number): OpwError {
  for (const line of stderr.split("\n").reverse()) {
    if (!line.startsWith('{"error"')) continue;
    try {
      const { error } = JSON.parse(line) as { error: { message: string; hint?: string } };
      return new OpwError(String(error.message), exit, error.hint);
    } catch {
      break;
    }
  }
  return new OpwError(`opw exited with code ${exit}.`, exit);
}

/** Runs opw and returns what it printed. */
export function runOpw(opw: Opw, args: string[], o: RunOptions = {}): Promise<string> {
  return new Promise((resolve, reject) => {
    // cwd: nothing in the workspace should affect how opw behaves
    const child = spawn(opw.file, [...opw.pre, ...args], { cwd: os.homedir(), env: { ...(o.env ?? process.env), NO_COLOR: "1", ...opw.env }, stdio: ["pipe", "pipe", "pipe"], windowsHide: true });
    const out: Buffer[] = [];
    let size = 0;
    let stderr = "";
    let failure: string | null = null;
    const stop = (why: string) => {
      failure = why;
      child.kill("SIGKILL");
    };
    const timer = setTimeout(() => stop("opw took too long to answer."), o.timeoutMs ?? 60_000);
    child.stdout.on("data", (c: Buffer) => {
      size += c.length;
      if (size > MAX_OUTPUT) stop("opw printed too much.");
      else out.push(c);
    });
    child.stderr.setEncoding("utf8").on("data", (d: string) => {
      stderr = (stderr + d).slice(-64 * 1024);
    });
    child.stdin.on("error", () => {});
    child.on("error", (e) => {
      clearTimeout(timer);
      reject(new OpwError(`Can't run opw (${(e as NodeJS.ErrnoException).code ?? e.message}).`));
    });
    child.on("close", (code) => {
      clearTimeout(timer);
      if (!failure && code === 0) return resolve(Buffer.concat(out).toString("utf8"));
      const err = failure ? new OpwError(failure) : errorFrom(stderr, code ?? 1);
      for (const s of [o.input, ...(o.secrets ?? [])]) if (s) err.message = err.message.split(s).join("…");
      reject(err);
    });
    child.stdin.end(o.input ?? "");
  });
}
