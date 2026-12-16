/**
 * What a project tells `opw agent hook`, in .openpassword/agent.json (docs/ai-agents.md), and which files an
 * agent must not read.
 */
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { configDir } from "../../files.ts";

export const CONFIG_FILE = path.join(".openpassword", "agent.json");

export interface ProjectEnvironment {
  /** name or id of the environment the project needs */
  environment?: string;
  vault?: string;
  /** variables that must be there with a value */
  variables?: string[];
  /** where `opw environment mount` serves it (relative to the project) */
  mount?: string;
}

/**
 * Where `sign_in_to_website` may be used from this project. It can only narrow what the person starting the server
 * allowed (an agent may create this file, so it must not be able to widen anything).
 */
export interface ProjectSignIn {
  /** sites (host or domain) the agent may sign in to; empty = no limit by site */
  sites: string[];
  /** logins (id, title or vault/title) it may use; empty = no limit by item */
  items: string[];
}

export interface Project {
  /** the directory holding .openpassword/ */
  root: string;
  environments: ProjectEnvironment[];
  /** more files the agent must not read (globs) */
  protect: string[];
  /** files that look secret but aren't (globs) */
  allow: string[];
  signIn?: ProjectSignIn;
  /** why the file couldn't be used; the hook then fails closed */
  error?: string;
}

const isObject = (v: unknown): v is Record<string, unknown> => !!v && typeof v === "object" && !Array.isArray(v);
const strings = (v: unknown, what: string): string[] => {
  if (v === undefined) return [];
  if (!Array.isArray(v) || v.some((s) => typeof s !== "string" || !s)) throw new Error(`"${what}" must be a list of strings`);
  return v as string[];
};

export function parseProject(text: string, root: string): Project {
  const data: unknown = JSON.parse(text);
  if (!isObject(data)) throw new Error("it must be a JSON object");
  // a misspelled key would silently switch a check off
  for (const k of Object.keys(data)) if (!["$schema", "environments", "protect", "allow", "signIn"].includes(k)) throw new Error(`unknown key "${k}"`);
  const list = data.environments ?? [];
  if (!Array.isArray(list)) throw new Error('"environments" must be a list');
  const environments = list.map((e, i): ProjectEnvironment => {
    const at = `environments[${i}]`;
    if (!isObject(e)) throw new Error(`${at} must be an object`);
    for (const k of Object.keys(e)) if (!["environment", "vault", "variables", "mount"].includes(k)) throw new Error(`unknown key "${k}" in ${at}`);
    for (const k of ["environment", "vault", "mount"]) if (e[k] !== undefined && (typeof e[k] !== "string" || !e[k])) throw new Error(`${at}.${k} must be a string`);
    if (!e.environment && !e.mount) throw new Error(`${at} needs "environment" or "mount"`);
    return { environment: e.environment as string | undefined, vault: e.vault as string | undefined, mount: e.mount as string | undefined, variables: strings(e.variables, `${at}.variables`) };
  });
  let signIn: ProjectSignIn | undefined;
  if (data.signIn !== undefined) {
    const s = data.signIn;
    if (!isObject(s)) throw new Error('"signIn" must be an object');
    for (const k of Object.keys(s)) if (!["sites", "items"].includes(k)) throw new Error(`unknown key "${k}" in signIn`);
    signIn = { sites: strings(s.sites, "signIn.sites"), items: strings(s.items, "signIn.items") };
  }
  return { root, environments, protect: strings(data.protect, "protect"), allow: strings(data.allow, "allow"), ...(signIn ? { signIn } : {}) };
}

/** The nearest .openpassword/agent.json at or above `dir`. */
export function findProject(dir: string): Project | null {
  let cur = path.resolve(dir);
  for (;;) {
    const file = path.join(cur, CONFIG_FILE);
    let text: string | null = null;
    try {
      text = fs.readFileSync(file, "utf8");
    } catch (e) {
      const code = (e as NodeJS.ErrnoException).code;
      if (code !== "ENOENT" && code !== "ENOTDIR") return { root: cur, environments: [], protect: [], allow: [], error: `${file} can't be read (${code})` };
    }
    if (text !== null) {
      try {
        return parseProject(text, cur);
      } catch (e) {
        return { root: cur, environments: [], protect: [], allow: [], error: `${file} is invalid: ${(e as Error).message}` };
      }
    }
    const up = path.dirname(cur);
    if (up === cur) return null;
    cur = up;
  }
}

const caseless = process.platform === "darwin" || process.platform === "win32";

function globRe(glob: string): RegExp {
  let re = "";
  for (let i = 0; i < glob.length; i++) {
    const c = glob[i];
    if (c === "*") {
      if (glob[i + 1] === "*") {
        i++;
        if (glob[i + 1] === "/") {
          i++;
          re += "(?:.*/)?";
        } else re += ".*";
      } else re += "[^/]*";
    } else if (c === "?") re += "[^/]";
    else re += c.replace(/[.+^${}()|[\]\\]/g, "\\$&");
  }
  return new RegExp(`^${re}$`, caseless ? "i" : "");
}

/** A pattern without "/" matches the file name anywhere; with one, the path from the project's root. */
export function matchesGlob(file: string, root: string, globs: string[]): boolean {
  const rel = path.relative(root, file).split(path.sep).join("/");
  return globs.some((g) => {
    const re = globRe(g.replace(/^\.\//, ""));
    return g.includes("/") ? re.test(rel) || re.test(file) : re.test(path.basename(file));
  });
}

const TEMPLATE_PART = /(^|[._-])(example|sample|template|dist|defaults?|schema)([._-]|$)/i;

export const expandHome = (p: string) => (p === "~" || p.startsWith("~/") ? path.join(os.homedir(), p.slice(1)) : p);

const lstat = (p: string) => {
  try {
    return fs.statSync(p);
  } catch {
    return null;
  }
};
const realpath = (p: string) => {
  try {
    return fs.realpathSync(p);
  } catch {
    return p;
  }
};
const inside = (file: string, dir: string) => {
  const rel = path.relative(dir, file);
  return rel === "" || (!rel.startsWith("..") && !path.isAbsolute(rel));
};
const same = (a: string, b: string) => (caseless ? a.toLowerCase() === b.toLowerCase() : a === b);

export type Secrecy = "mount" | "file" | "config" | null;

/**
 * Whether an agent may read `file` (absolute). "mount": a mounted environment (also not to be written);
 * "file": a plaintext secret file; "config": opw's own files.
 */
export function secrecy(file: string, project: Project | null): Secrecy {
  const candidates = [...new Set([file, realpath(file)])];
  for (const f of candidates) {
    if (project && project.environments.some((e) => e.mount && same(path.resolve(project.root, expandHome(e.mount)), f))) return "mount";
    if (lstat(f)?.isFIFO()) return "mount";
  }
  for (const f of candidates) {
    if (inside(f, path.resolve(configDir()))) return "config";
    if (project && matchesGlob(f, project.root, project.allow)) continue;
    if (project && matchesGlob(f, project.root, project.protect)) return "file";
    const name = path.basename(f).toLowerCase();
    if (TEMPLATE_PART.test(name)) continue;
    if (name === ".env" || name.startsWith(".env.")) return "file";
    // "foo.env" is only a file when there is one: "process.env" is a common search word
    if (name.endsWith(".env") && lstat(f)?.isFile()) return "file";
    if (/^id_(rsa|ed25519|ecdsa|dsa)$/.test(name) || name === ".netrc") return "file";
  }
  return null;
}

/** Is `file` the project's hook configuration (which an agent mustn't change)? */
export const isProjectConfig = (file: string) => file.split(path.sep).slice(-2).join("/").toLowerCase() === ".openpassword/agent.json";
