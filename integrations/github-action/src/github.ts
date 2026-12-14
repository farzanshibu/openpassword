/**
 * The GitHub Actions side of the action, with no network code: inputs, workflow commands (masking,
 * errors), the GITHUB_ENV / GITHUB_OUTPUT file format and the variable names that must never be exported.
 */
import { randomBytes } from "node:crypto";
import { changesHowProgramsRun } from "../../../packages/core/src/environments.ts";

export type Env = Record<string, string | undefined>;

// ───────────────────────────── inputs ─────────────────────────────

/** An action input, as the runner passes it: INPUT_<NAME>, upper-cased, hyphens kept. */
export const input = (env: Env, name: string): string => (env[`INPUT_${name.replace(/ /g, "_").toUpperCase()}`] ?? "").trim();

export function booleanInput(env: Env, name: string, fallback: boolean): boolean {
  const v = input(env, name);
  if (!v) return fallback;
  if (/^(true|True|TRUE)$/.test(v)) return true;
  if (/^(false|False|FALSE)$/.test(v)) return false;
  throw new Error(`The input "${name}" must be true or false.`);
}

export interface EnvironmentSpec {
  /** vault name or id; null: any vault the service account can open */
  vault: string | null;
  environment: string;
}

/** One environment per line: `<environment>` or `<vault>/<environment>` ("/" inside a name is written %2F). */
export function parseEnvironmentList(text: string, defaultVault: string | null): EnvironmentSpec[] {
  return text
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter((l) => l && !l.startsWith("#"))
    .map((line) => {
      const bad = () => new Error(`Invalid environment "${line}": use <environment> or <vault>/<environment> (write "/" inside a name as %2F, "%" as %25).`);
      let parts: string[];
      try {
        parts = line.replace(/^opw:\/\//, "").split("/").map((s) => decodeURIComponent(s));
      } catch {
        throw bad();
      }
      if (parts.length > 2 || parts.some((p) => !p.trim())) throw bad();
      return parts.length === 2 ? { vault: parts[0], environment: parts[1] } : { vault: defaultVault, environment: parts[0] };
    });
}

// ───────────────────────────── variable names ─────────────────────────────

/*
 * Names that change how later steps run programs (which binary or library gets loaded, extra interpreter options,
 * which configuration or certificates are trusted) or that belong to the runner. A vault item must not be able to
 * set them: whoever can edit a shared environment would otherwise run code in the pipeline.
 * Compared upper-case, because Windows environment names ignore case.
 */
/** the runner's own, on top of what changes how programs run (core) */
const BLOCKED_PREFIXES = ["GITHUB_", "RUNNER_", "ACTIONS_", "INPUT_", "STATE_"];

/** Letters, digits, "_", "." and "-": nothing that could break out of the NAME<<DELIMITER line. */
const NAME_RE = /^[A-Za-z_][A-Za-z0-9_.-]*$/;

/** Why `name` can't be exported to later steps, or null. */
export function blockedName(name: string): string | null {
  if (!NAME_RE.test(name)) return "it isn't a valid variable name";
  const u = name.toUpperCase();
  const prefix = BLOCKED_PREFIXES.find((p) => u.startsWith(p));
  if (prefix) return `names starting with ${prefix} are reserved`;
  return changesHowProgramsRun(name) ? "it changes how later steps run programs" : null;
}

// ───────────────────────────── workflow commands ─────────────────────────────

/** Escaping for the data part of a workflow command. */
export const escapeData = (s: string) => s.replace(/%/g, "%25").replace(/\r/g, "%0D").replace(/\n/g, "%0A");

/** Text from outside (item names, error messages) in an ordinary log line: it can't start a workflow command. */
export const logSafe = (s: string) =>
  s
    .replace(/[\r\n\u2028\u2029]+/g, " ")
    .replace(/##\[/g, "## [")
    .replace(/^\s*::/, ": :");

const URL_WITH_PASSWORD = /^[a-z][a-z0-9+.-]*:\/\/[^/?#\s]*:[^/?#\s]*@/i;

/** A value that has to be masked even though the field wasn't marked secret. */
export const looksSecret = (value: string) => URL_WITH_PASSWORD.test(value.trim());

/**
 * Everything to register with ::add-mask:: for one secret: the value, each of its lines (a multi-line key is often
 * printed line by line; lines shorter than 3 characters, like "{", are left alone) and the password inside a URL.
 */
export function maskVariants(value: string): string[] {
  if (!value.trim()) return [];
  const out = new Set<string>([value, value.trim()]);
  const lines = value.split(/\r\n|\r|\n/);
  if (lines.length > 1) {
    for (const line of lines) {
      if (line.trim().length < 3) continue;
      out.add(line);
      out.add(line.trim());
    }
  }
  if (looksSecret(value)) {
    try {
      const { password } = new URL(value.trim());
      if (password) {
        out.add(password);
        out.add(decodeURIComponent(password));
      }
    } catch {
      /* not a URL the parser accepts: the whole value is masked anyway */
    }
  }
  return [...out].filter((v) => v.trim());
}

export const maskCommand = (value: string) => `::add-mask::${escapeData(value)}`;

// ───────────────────────────── GITHUB_ENV / GITHUB_OUTPUT ─────────────────────────────

const randomDelimiter = () => `opw_${randomBytes(18).toString("hex")}`;

/** `NAME<<delimiter\nvalue\ndelimiter\n`, with a delimiter that can't be guessed and doesn't occur in the value. */
export function fileEntry(name: string, value: string, delimiter: () => string = randomDelimiter): string {
  if (!NAME_RE.test(name)) throw new Error(`"${logSafe(name)}" isn't a valid variable name.`);
  let d = delimiter();
  for (let i = 0; value.includes(d) || name.includes(d); i++) {
    if (i === 10) throw new Error(`Couldn't make a delimiter for ${name}.`);
    d = delimiter();
  }
  return `${name}<<${d}\n${value}\n${d}\n`;
}
