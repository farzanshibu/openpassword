import { chmodSync, existsSync, mkdirSync, writeFileSync } from "node:fs";
import path from "node:path";
import { shell } from "electron";
import { AgentConfigError, configTemplate, readAgentConfig, selectKeys } from "../shared/agent-config.ts";
import { blobFromPublicKeyLine, fingerprint, parsePrivateKey, publicKeyLine } from "../shared/ssh-keys.ts";
import { publicKeyFileName } from "../shared/ssh-config.ts";
import { showAppWindow } from "./app-window.ts";
import type { SshApprovalMode } from "../shared/settings.ts";
import { isTestMode, testNumber } from "./env.ts";
import { openPasswordDir } from "./home-dir.ts";
import { askPage, pageEvents, vaultState } from "./page-bridge.ts";
import { settings, settingsEvents } from "./settings.ts";
import { clearSshActivity } from "./ssh-activity.ts";
import { t } from "@openpassword/core/i18n/index";
import { agentRunning, agentSocketPath, defaultSocketPath, forgetApprovals, setApprovalMode, startAgent, stopAgent, type AgentKey, type KeySource } from "./ssh-agent.ts";

/**
 * Connects the SSH agent to the vault page: SSH Key items' public keys and, per approved signature, one private
 * key. The page answers `ssh-keys` / `ssh-private-key` requests (see README → "SSH agent" for the web app side).
 */
let agentError: string | null = null;
/** false once the vault page answered that it doesn't know the SSH requests (an older web app) */
let pageSupportsSsh: boolean | null = null;

const optional = (v: unknown) => v === undefined || typeof v === "string";
const validKey = (k: unknown): k is AgentKey =>
  !!k &&
  typeof k === "object" &&
  typeof (k as AgentKey).itemId === "string" &&
  typeof (k as AgentKey).title === "string" &&
  typeof (k as AgentKey).publicKey === "string" &&
  optional((k as AgentKey).vaultId) &&
  optional((k as AgentKey).vault);

function waitUnlocked(): Promise<boolean> {
  if (vaultState().phase === "unlocked") return Promise.resolve(true);
  showAppWindow();
  const ms = testNumber("OPENPASSWORD_DESKTOP_TEST_SSH_UNLOCK_WAIT_MS", 60_000);
  return new Promise((resolve) => {
    const t = setTimeout(() => done(false), ms);
    const on = (s: { phase: string }) => s.phase === "unlocked" && done(true);
    const done = (v: boolean) => {
      clearTimeout(t);
      pageEvents.off("state", on);
      resolve(v);
    };
    pageEvents.on("state", on);
  });
}

const pageSource: KeySource = {
  async list() {
    if (vaultState().phase !== "unlocked") return null;
    try {
      const keys = await askPage<unknown>({ type: "ssh-keys" });
      pageSupportsSsh = true;
      return Array.isArray(keys) ? keys.filter(validKey).slice(0, 200) : [];
    } catch (e) {
      if (/Unknown request/.test(String(e))) pageSupportsSsh = false;
      return [];
    }
  },
  async privateKey(itemId) {
    if (vaultState().phase !== "unlocked") return null;
    const k = await askPage<unknown>({ type: "ssh-private-key", itemId }).catch(() => null);
    return typeof k === "string" ? k : null;
  },
  waitUnlocked,
};

/** Development/test only: SSH keys held in memory instead of the vault (the vault's lock state still applies). */
let testKeys: { itemId: string; title: string; privateKey: string; vaultId?: string; vault?: string }[] | null = null;
const testSource: KeySource = {
  async list() {
    if (vaultState().phase !== "unlocked") return null;
    return (testKeys ?? []).map(({ privateKey, ...k }) => ({ ...k, publicKey: publicKeyLine(parsePrivateKey(privateKey).publicBlob) }));
  },
  async privateKey(itemId) {
    return vaultState().phase === "unlocked" ? (testKeys?.find((k) => k.itemId === itemId)?.privateKey ?? null) : null;
  },
  waitUnlocked,
};

// ── which keys, in what order ──────────────────────────

export const agentConfigPath = () => path.join(openPasswordDir(), "ssh-agent.json");

/** what the last listing made of the configuration file */
let lastSelection = { total: 0, offered: 0, unmatched: [] as string[] };
let configError: string | null = null;

/** The keys of a source as the configuration file allows them. A file that can't be used offers nothing. */
function configured(src: KeySource): KeySource {
  return {
    ...src,
    async list() {
      const all = await src.list();
      if (all === null) return null;
      try {
        const config = readAgentConfig(agentConfigPath());
        const picked = config ? selectKeys(config, all) : { keys: all, unmatched: [] };
        configError = null;
        lastSelection = { total: all.length, offered: picked.keys.length, unmatched: picked.unmatched.map((r) => [r.vault, r.item].filter(Boolean).join(" / ")) };
        return picked.keys;
      } catch (e) {
        if (!(e instanceof AgentConfigError)) throw e;
        configError = e.message;
        lastSelection = { total: all.length, offered: 0, unmatched: [] };
        return [];
      }
    },
  };
}

export interface AgentConfigStatus {
  path: string;
  /** "none": no file, every key is offered */
  state: "none" | "ok" | "error";
  error: string | null;
  total: number;
  offered: number;
  /** entries that name no key */
  unmatched: string[];
}

function configStatus(): AgentConfigStatus {
  const file = agentConfigPath();
  let state: AgentConfigStatus["state"] = "none";
  let error: string | null = null;
  try {
    // the file is checked even while locked, so a mistake shows as soon as it's saved
    if (readAgentConfig(file)) state = "ok";
    if (state === "ok" && configError) error = configError;
  } catch (e) {
    error = e instanceof Error ? e.message : String(e);
  }
  return { path: file, state: error ? "error" : state, error, ...lastSelection };
}

/** Writes a configuration file listing the current keys (never over an existing one) and shows it. */
export async function createAgentConfig(): Promise<void> {
  const file = agentConfigPath();
  if (!existsSync(file)) {
    const keys = await (testKeys ? testSource : pageSource).list();
    if (!keys?.length) throw new Error(t("Unlock OpenPassword to see your SSH keys."));
    mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 });
    writeFileSync(file, configTemplate(keys), { mode: 0o600, flag: "wx" });
  }
  revealAgentConfig();
}

export function revealAgentConfig() {
  if (!isTestMode() && existsSync(agentConfigPath())) shell.showItemInFolder(agentConfigPath());
}

/**
 * For a per-host `IdentityFile`: ssh picks the agent key matching a public key file, so one can be saved in
 * ~/.openpassword/keys. Public keys only.
 */
export async function savePublicKey(itemId: unknown): Promise<string> {
  const src = testKeys ? testSource : pageSource;
  const key = (await configured(src).list())?.find((k) => k.itemId === itemId);
  const blob = key && blobFromPublicKeyLine(key.publicKey);
  if (!key || !blob) throw new Error(t("That key isn't offered by the agent."));
  const dir = path.join(openPasswordDir(), "keys");
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  const file = path.join(dir, publicKeyFileName(key.title, fingerprint(blob)));
  writeFileSync(file, `${key.publicKey.split(/\s+/).slice(0, 2).join(" ")}\n`, { mode: 0o644 });
  if (process.platform !== "win32") chmodSync(file, 0o644);
  return file;
}

export function setSshTestKeys(keys: typeof testKeys) {
  if (!isTestMode()) return;
  testKeys = keys;
  void applyAgentSetting();
}

async function applyAgentSetting() {
  setApprovalMode(settings().sshApproval, settings().sshApprovalAllApps);
  if (!settings().sshAgent) {
    agentError = null;
    await stopAgent();
    return;
  }
  try {
    await startAgent(configured(testKeys ? testSource : pageSource), defaultSocketPath());
    agentError = null;
  } catch (e) {
    agentError = e instanceof Error ? e.message : String(e);
  }
}

export interface SshStatus {
  enabled: boolean;
  running: boolean;
  socketPath: string;
  error: string | null;
  /** null: unknown yet; false: this server's web app can't serve SSH keys yet */
  pageSupport: boolean | null;
  approval: SshApprovalMode;
  platform: NodeJS.Platform;
  config: AgentConfigStatus;
}

export function sshStatus(): SshStatus {
  return { enabled: settings().sshAgent, running: agentRunning(), socketPath: agentSocketPath() ?? defaultSocketPath(), error: agentError, pageSupport: testKeys ? true : pageSupportsSsh, approval: settings().sshApproval, platform: process.platform, config: configStatus() };
}

/** The keys the agent offers right now, in its order (public keys only; empty while locked). */
export async function sshKeys(): Promise<{ keys: { itemId: string; title: string; vault?: string; publicKey: string }[]; config: AgentConfigStatus }> {
  const list = await configured(testKeys ? testSource : pageSource).list();
  return { keys: (list ?? []).map((k) => ({ itemId: k.itemId, title: k.title, vault: k.vault, publicKey: k.publicKey })), config: configStatus() };
}

export function initSsh() {
  void applyAgentSetting();
  type Watched = { sshAgent: boolean; sshApproval: string; sshApprovalAllApps: boolean };
  settingsEvents.on("change", (next: Watched, prev: Watched) => {
    if ((["sshAgent", "sshApproval", "sshApprovalAllApps"] as const).some((k) => next[k] !== prev[k])) void applyAgentSetting();
  });
  // approvals last until OpenPassword locks
  pageEvents.on("state", (s: { phase: string; travelMode?: boolean }, prev: { phase: string; travelMode?: boolean }) => {
    if (prev.phase === "unlocked" && s.phase !== "unlocked") forgetApprovals();
    // Travel Mode hides vaults everywhere: the log names keys that may be in them
    if (s.travelMode && !prev.travelMode) clearSshActivity();
  });
}

export const shutdownSsh = () => stopAgent();
