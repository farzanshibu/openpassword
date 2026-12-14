/**
 * The SSH agent's optional configuration file (~/.openpassword/ssh-agent.json): which keys it offers, and in what
 * order. Servers count every key offered as an authentication attempt (OpenSSH: MaxAuthTries 6), so the order matters.
 *
 *   {
 *     "keys": [
 *       { "item": "GitHub deploy key" },
 *       { "vault": "Work", "item": "Build server" },
 *       { "vault": "Personal" }
 *     ],
 *     "includeOthers": false
 *   }
 *
 * No file: every SSH key is offered. A file that can't be trusted or doesn't parse: nothing is offered (offering
 * everything would undo the restriction the person asked for). Node only (no Electron): unit-tested.
 */
import { closeSync, constants, fstatSync, lstatSync, openSync, readFileSync, realpathSync, statSync, type Stats } from "node:fs";
import path from "node:path";
import { t } from "@openpassword/core/i18n/index";

export interface KeyRule {
  /** item title (any case) or id */
  item?: string;
  /** vault name (any case) or id */
  vault?: string;
}

export interface AgentConfig {
  keys: KeyRule[];
  /** offer the keys no rule names too, after the listed ones */
  includeOthers: boolean;
}

export interface ConfigurableKey {
  itemId: string;
  title: string;
  vaultId?: string;
  vault?: string;
}

export class AgentConfigError extends Error {}

const MAX_BYTES = 64 * 1024;
const MAX_RULES = 500;

export function parseAgentConfig(text: string): AgentConfig {
  let raw: unknown;
  try {
    raw = JSON.parse(text);
  } catch (e) {
    throw new AgentConfigError(t("The file isn't valid JSON: {message}", { message: (e as Error).message }));
  }
  const isObject = (v: unknown): v is Record<string, unknown> => !!v && typeof v === "object" && !Array.isArray(v);
  if (!isObject(raw)) throw new AgentConfigError(t("The file must hold a JSON object."));
  const unknown = Object.keys(raw).find((k) => k !== "keys" && k !== "includeOthers");
  if (unknown !== undefined) throw new AgentConfigError(t("Unknown setting “{name}”.", { name: unknown }));
  if (!Array.isArray(raw.keys) || raw.keys.length > MAX_RULES) throw new AgentConfigError(t("“keys” must be a list."));
  if (raw.includeOthers !== undefined && typeof raw.includeOthers !== "boolean") throw new AgentConfigError(t("“includeOthers” must be true or false."));
  const keys = raw.keys.map((r, i): KeyRule => {
    const bad = () => new AgentConfigError(t("Entry {number} in “keys” needs an “item”, a “vault” or both, as text.", { number: i + 1 }));
    if (!isObject(r)) throw bad();
    const extra = Object.keys(r).find((k) => k !== "item" && k !== "vault");
    if (extra !== undefined) throw new AgentConfigError(t("Unknown setting “{name}”.", { name: extra }));
    const rule: KeyRule = {};
    for (const k of ["item", "vault"] as const) {
      const v = r[k];
      if (v === undefined) continue;
      if (typeof v !== "string" || !v.trim() || v.length > 512) throw bad();
      rule[k] = v.trim();
    }
    if (!rule.item && !rule.vault) throw bad();
    return rule;
  });
  return { keys, includeOthers: raw.includeOthers === true };
}

const same = (wanted: string, id: string | undefined, name: string | undefined) => wanted === id || (name !== undefined && wanted.toLowerCase() === name.toLowerCase());

const matches = (rule: KeyRule, k: ConfigurableKey) =>
  (rule.item === undefined || same(rule.item, k.itemId, k.title)) && (rule.vault === undefined || same(rule.vault, k.vaultId, k.vault));

export interface Selection<K> {
  keys: K[];
  /** rules that matched nothing (misspelt, or the key is gone) */
  unmatched: KeyRule[];
}

/** The keys to offer, in the order of the rules (a key listed twice keeps its first place). */
export function selectKeys<K extends ConfigurableKey>(config: AgentConfig, all: readonly K[]): Selection<K> {
  // a web app that doesn't send vault names can't honour vault rules: say so instead of offering the wrong keys
  if (config.keys.some((r) => r.vault !== undefined) && all.some((k) => k.vaultId === undefined))
    throw new AgentConfigError(t("This server's web app doesn't tell the desktop app which vault a key is in — update the server, or use only “item” entries."));
  const chosen = new Set<K>();
  const unmatched: KeyRule[] = [];
  const byTitle = (a: K, b: K) => a.title.localeCompare(b.title) || a.itemId.localeCompare(b.itemId);
  for (const rule of config.keys) {
    const found = all.filter((k) => matches(rule, k)).sort(byTitle);
    if (!found.length) unmatched.push(rule);
    for (const k of found) chosen.add(k);
  }
  if (config.includeOthers) for (const k of all) chosen.add(k);
  return { keys: [...chosen], unmatched };
}

/** A starting point listing the current keys in their current order. */
export function configTemplate(keys: readonly ConfigurableKey[]): string {
  const rules = keys.map((k) => ({ ...(k.vault ? { vault: k.vault } : {}), item: k.title }));
  return `${JSON.stringify({ keys: rules, includeOthers: true }, null, 2)}\n`;
}

// ── the file ───────────────────────────────────────────

/** Who the file and its folder must belong to; null: ownership and modes can't be checked (Windows). */
const currentUid = () => (process.platform === "win32" ? null : (process.getuid?.() ?? null));

function checkFile(st: Stats, uid: number | null) {
  if (!st.isFile()) throw new AgentConfigError(t("It isn't a regular file."));
  if (st.size > MAX_BYTES) throw new AgentConfigError(t("The file is too large."));
  if (uid === null) return;
  if (st.uid !== uid) throw new AgentConfigError(t("It belongs to another user, so it isn't used."));
  if (st.mode & 0o022) throw new AgentConfigError(t("Other users can write to it, so it isn't used. Run: chmod 600 on it."));
}

/** Whoever can write to the folder can replace the file, unless the sticky bit is set (/tmp). */
function checkFolder(dir: string, uid: number | null) {
  if (uid === null) return;
  const st = statSync(dir);
  if (st.uid !== uid && st.uid !== 0) throw new AgentConfigError(t("Its folder belongs to another user, so it isn't used."));
  if (st.mode & 0o022 && !(st.mode & 0o1000)) throw new AgentConfigError(t("Other users can write to its folder, so it isn't used."));
}

/** null when there's no file. Throws AgentConfigError when it can't be trusted or understood. */
export function readAgentConfig(file: string, uid: number | null = currentUid()): AgentConfig | null {
  try {
    lstatSync(file);
  } catch (e) {
    if ((e as NodeJS.ErrnoException).code === "ENOENT" || (e as NodeJS.ErrnoException).code === "ENOTDIR") return null;
    throw new AgentConfigError((e as Error).message);
  }
  let fd: number | null = null;
  try {
    // a symlink (dotfiles) is fine when both it and what it points to are only the person's to change
    const real = realpathSync(file);
    checkFolder(path.dirname(path.resolve(file)), uid);
    checkFolder(path.dirname(real), uid);
    fd = openSync(real, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0) | (constants.O_NONBLOCK ?? 0));
    checkFile(fstatSync(fd), uid);
    return parseAgentConfig(readFileSync(fd, "utf8"));
  } catch (e) {
    if (e instanceof AgentConfigError) throw e;
    throw new AgentConfigError((e as Error).message);
  } finally {
    if (fd !== null) closeSync(fd);
  }
}
