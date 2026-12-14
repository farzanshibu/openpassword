import { parsePrivateKey, publicKeyLine } from "../shared/ssh-keys.ts";
import { showAppWindow } from "./app-window.ts";
import { isTestMode, testNumber } from "./env.ts";
import { askPage, pageEvents, vaultState } from "./page-bridge.ts";
import { settings, settingsEvents } from "./settings.ts";
import { agentRunning, agentSocketPath, defaultSocketPath, forgetApprovals, setApprovalMode, startAgent, stopAgent, type AgentKey, type KeySource } from "./ssh-agent.ts";

/**
 * Connects the SSH agent to the vault page: SSH Key items' public keys and, per approved signature, one private
 * key. The page answers `ssh-keys` / `ssh-private-key` requests (see README → "SSH agent" for the web app side).
 */
let agentError: string | null = null;
/** false once the vault page answered that it doesn't know the SSH requests (an older web app) */
let pageSupportsSsh: boolean | null = null;

const validKey = (k: unknown): k is AgentKey =>
  !!k && typeof k === "object" && typeof (k as AgentKey).itemId === "string" && typeof (k as AgentKey).title === "string" && typeof (k as AgentKey).publicKey === "string";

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
let testKeys: { itemId: string; title: string; privateKey: string }[] | null = null;
const testSource: KeySource = {
  async list() {
    if (vaultState().phase !== "unlocked") return null;
    return (testKeys ?? []).map((k) => ({ itemId: k.itemId, title: k.title, publicKey: publicKeyLine(parsePrivateKey(k.privateKey).publicBlob) }));
  },
  async privateKey(itemId) {
    return vaultState().phase === "unlocked" ? (testKeys?.find((k) => k.itemId === itemId)?.privateKey ?? null) : null;
  },
  waitUnlocked,
};

export function setSshTestKeys(keys: typeof testKeys) {
  if (!isTestMode()) return;
  testKeys = keys;
  void applyAgentSetting();
}

async function applyAgentSetting() {
  setApprovalMode(settings().sshApproval);
  if (!settings().sshAgent) {
    agentError = null;
    await stopAgent();
    return;
  }
  try {
    await startAgent(testKeys ? testSource : pageSource, defaultSocketPath());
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
  approval: "app" | "always";
  platform: NodeJS.Platform;
}

export function sshStatus(): SshStatus {
  return { enabled: settings().sshAgent, running: agentRunning(), socketPath: agentSocketPath() ?? defaultSocketPath(), error: agentError, pageSupport: testKeys ? true : pageSupportsSsh, approval: settings().sshApproval, platform: process.platform };
}

/** The keys the agent offers right now (public keys only; empty while locked). */
export async function sshKeys(): Promise<{ title: string; publicKey: string }[]> {
  const src = testKeys ? testSource : pageSource;
  const list = await src.list();
  return (list ?? []).map((k) => ({ title: k.title, publicKey: k.publicKey }));
}

export function initSsh() {
  void applyAgentSetting();
  settingsEvents.on("change", (next: { sshAgent: boolean; sshApproval: string }, prev: { sshAgent: boolean; sshApproval: string }) => {
    if (next.sshAgent !== prev.sshAgent || next.sshApproval !== prev.sshApproval) void applyAgentSetting();
  });
  // approvals last until OpenPassword locks
  pageEvents.on("state", (s: { phase: string }, prev: { phase: string }) => {
    if (prev.phase === "unlocked" && s.phase !== "unlocked") forgetApprovals();
  });
}

export const shutdownSsh = () => stopAgent();
