import { chmodSync, constants, copyFileSync, existsSync, lstatSync, mkdirSync, readFileSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { spawn } from "node:child_process";
import os from "node:os";
import path from "node:path";
import { dialog } from "electron";
import { t } from "@openpassword/core/i18n/index";
import { formatSshAddress } from "@openpassword/core/ssh";
import { publicKeyFileName } from "../shared/ssh-config.ts";
import { readDiskKey, scanSshFolder, type DiskKey } from "../shared/ssh-disk.ts";
import { blobFromPublicKeyLine, fingerprint } from "../shared/ssh-keys.ts";
import { buildSshConfig, configHeader, configHosts, customTerminal, defaultTerminal, hasInclude, includeLine, sanitizeHosts, sshArguments, withInclude, type CommandPlan, type SshHost } from "../shared/ssh-hosts.ts";
import { isTestMode } from "./env.ts";
import { openPasswordDir, sshDir } from "./home-dir.ts";
import { askPage, pageEvents, vaultState } from "./page-bridge.ts";
import { patchSettings, settings, settingsEvents } from "./settings.ts";
import { defaultSocketPath } from "./ssh-agent.ts";

/**
 * SSH servers from items: opening one in the person's terminal, and ~/.openpassword/ssh-config with each server's key
 * (off by default). Also the check of the private keys lying in ~/.ssh. Rules and threat notes: shared/ssh-hosts.ts,
 * shared/ssh-disk.ts and docs/ssh.md.
 */

const configFile = () => path.join(openPasswordDir(), "ssh-config");
const home = () => os.homedir();
/** as ssh_config takes it: "~/…" under the home folder */
const tilde = (p: string) => (p.startsWith(`${home()}/`) ? `~${p.slice(home().length)}` : p);
const agentSocket = () => (process.platform === "win32" ? null : defaultSocketPath());

let hosts: SshHost[] = [];

async function loadHosts(): Promise<SshHost[]> {
  if (vaultState().phase !== "unlocked") return [];
  try {
    hosts = sanitizeHosts(await askPage<unknown>({ type: "ssh-hosts" }));
  } catch {
    hosts = []; // an older web app
  }
  return hosts;
}

export interface HostView {
  id: string;
  title: string;
  vault: string;
  address: string;
  hasKey: boolean;
  shared: boolean;
  /** goes into the configuration file */
  inConfig: boolean;
}

export async function sshHostList(): Promise<HostView[]> {
  const list = await loadHosts();
  const used = new Set(configHosts(list, settings().sshSharedHosts).map((h) => h.id));
  return list.map((h) => ({ id: h.id, title: h.title, vault: h.vault, address: formatSshAddress(h.address), hasKey: !!h.publicKey, shared: h.shared, inConfig: used.has(h.id) }));
}

// ── the configuration file ─────────────────────────────

function writePrivately(file: string, text: string, mode = 0o600) {
  mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 });
  const tmp = `${file}.${process.pid}.tmp`;
  rmSync(tmp, { force: true });
  writeFileSync(tmp, text, { mode, flag: "wx" });
  if (process.platform !== "win32") chmodSync(tmp, mode);
  renameSync(tmp, file);
}

/** The key's public half, which tells ssh which of the agent's keys to use. */
function publicKeyFile(h: SshHost): string {
  const file = path.join(openPasswordDir(), "keys", publicKeyFileName(h.title, h.fingerprint!));
  const text = `${h.publicKey}\n`;
  if (!existsSync(file) || readFileSync(file, "utf8") !== text) writePrivately(file, text, 0o644);
  return file;
}

let configError: string | null = null;

/** Rewrites the file from the unlocked vault; while locked the last one stays (it holds addresses, no secrets). */
export async function writeSshHostConfig(): Promise<void> {
  const file = configFile();
  try {
    if (!settings().sshHostConfig) {
      configError = null;
      // an Include of a missing file is fine for ssh; only ever remove our own
      if (existsSync(file) && readFileSync(file, "utf8").startsWith(configHeader)) rmSync(file);
      return;
    }
    if (vaultState().phase === "signedOut") return writePrivately(file, configHeader);
    if (vaultState().phase !== "unlocked") return;
    const list = configHosts(await loadHosts(), settings().sshSharedHosts);
    if (!settings().sshHostConfig || vaultState().phase !== "unlocked") return; // changed meanwhile
    const socket = agentSocket();
    writePrivately(file, buildSshConfig(list.map((h) => ({ address: h.address, identityFile: tilde(publicKeyFile(h)) })), socket && tilde(socket)));
    configError = null;
  } catch (e) {
    configError = e instanceof Error ? e.message : String(e);
  }
}

const userConfig = () => path.join(sshDir(), "config");
const spellings = () => [configFile(), tilde(configFile())];

export interface HostConfigStatus {
  enabled: boolean;
  path: string;
  error: string | null;
  /** the line for ~/.ssh/config */
  include: string;
  included: boolean;
}

export function sshHostConfigStatus(): HostConfigStatus {
  let included = false;
  try {
    included = hasInclude(readFileSync(userConfig(), "utf8"), spellings());
  } catch {
    /* no such file */
  }
  return { enabled: settings().sshHostConfig, path: configFile(), error: configError, include: includeLine(tilde(configFile())), included };
}

const stamp = () => new Date().toISOString().replace(/[-:]/g, "").replace("T", "-").slice(0, 15);

/**
 * Adds the Include line at the top of ~/.ssh/config, after asking and keeping a copy. A link (dotfiles kept elsewhere)
 * or a file that isn't this user's is left alone.
 */
export async function addSshInclude(): Promise<boolean> {
  const file = userConfig();
  let text = "";
  let mode = 0o600;
  const exists = existsSync(file);
  if (exists || isLink(file)) {
    const st = lstatSync(file);
    if (!st.isFile()) throw new Error(t("{path} is a link to another file. Add the line there yourself.", { path: tilde(file) }));
    if (process.getuid && st.uid !== process.getuid()) throw new Error(t("{path} belongs to another user. Add the line yourself.", { path: tilde(file) }));
    text = readFileSync(file, "utf8");
    mode = st.mode & 0o777;
    if (hasInclude(text, spellings())) return true;
  }
  const backup = `${file}.before-openpassword-${stamp()}`;
  const line = includeLine(tilde(configFile()));
  const answer = isTestMode()
    ? process.env.OPENPASSWORD_DESKTOP_TEST_SSH_INCLUDE === "approve"
    : (
        await dialog.showMessageBox({
          type: "question",
          message: t("Add this line to {path}?", { path: tilde(file) }),
          detail: `${line}\n\n${exists ? t("It goes at the top. Your current file is kept as {path}.", { path: tilde(backup) }) : t("The file doesn't exist yet, so it's created.")}`,
          buttons: [t("Add Line"), t("Cancel")],
          defaultId: 1,
          cancelId: 1,
        })
      ).response === 0;
  if (!answer) return false;
  if (exists) {
    if (readFileSync(file, "utf8") !== text) throw new Error(t("{path} was changed meanwhile. Try again.", { path: tilde(file) }));
    copyFileSync(file, backup, constants.COPYFILE_EXCL);
  }
  writePrivately(file, withInclude(text, tilde(configFile())), mode);
  return true;
}

const isLink = (p: string) => {
  try {
    return lstatSync(p).isSymbolicLink();
  } catch {
    return false;
  }
};

// ── opening a server in a terminal ─────────────────────

/** Development/test only: what would have been started. */
export let lastTerminalPlan: CommandPlan | null = null;

const installed = (cmd: string) => (process.env.PATH ?? "").split(path.delimiter).some((d) => d && existsSync(path.join(d, cmd)));

/** Opens one listed server. Takes the list's id, never an address, so only what an unlocked item says can be opened. */
export async function openSshHost(id: unknown): Promise<void> {
  const h = (await loadHosts()).find((x) => x.id === id);
  if (!h) throw new Error(t("That server isn't in your items any more."));
  const ssh = [process.platform === "win32" ? "ssh.exe" : "ssh", ...sshArguments(h.address, h.publicKey ? { publicKeyFile: publicKeyFile(h), socket: settings().sshAgent ? agentSocket() : null } : null)];
  const s = settings();
  const plan = s.sshTerminal === "custom" ? customTerminal(s.sshTerminalCommand, ssh) : defaultTerminal(process.platform, s.sshTerminal, h.address, ssh, installed);
  if (!plan) throw new Error(t("No terminal was found. Enter your terminal's command below."));
  if (isTestMode()) return void (lastTerminalPlan = plan);
  await new Promise<void>((resolve, reject) => {
    const failed = () => reject(new Error(t("“{command}” couldn't be started.", { command: plan.command })));
    // no shell; a console window of its own on Windows
    const child = spawn(plan.command, plan.args, { stdio: "ignore", detached: true, shell: false, cwd: home() });
    child.once("error", failed);
    child.once("spawn", () => (plan.command === "/usr/bin/open" ? undefined : (child.unref(), resolve())));
    // `open` says at once whether the app is there
    if (plan.command === "/usr/bin/open") child.once("exit", (code) => (code === 0 ? resolve() : failed()));
  });
}

/** Lets a server from a shared vault into the configuration file, or takes it out again. */
export function allowSshHost(id: unknown, allow: unknown) {
  if (typeof id !== "string" || !/^[0-9a-f]{32}$/.test(id) || !hosts.some((h) => h.id === id && h.shared)) throw new Error("Not allowed");
  const rest = settings().sshSharedHosts.filter((x) => x !== id);
  patchSettings({ sshSharedHosts: allow === true ? [...rest, id] : rest });
}

// ── keys on disk ───────────────────────────────────────

export type DiskKeyView = Omit<DiskKey, "path"> & {
  id: number;
  path: string;
  /** null: the vault is locked, or the key's public half isn't known */
  inVault: boolean | null;
};

/** What the last check found, by the number the settings window uses. Forgotten when the window closes. */
let found: DiskKey[] = [];

export const forgetDiskScan = () => void (found = []);

async function vaultFingerprints(): Promise<Set<string> | null> {
  if (vaultState().phase !== "unlocked") return null;
  const keys = await askPage<unknown>({ type: "ssh-public-keys" }).catch(() => null);
  if (!Array.isArray(keys)) return null;
  return new Set(keys.flatMap((k) => (typeof k === "string" ? [blobFromPublicKeyLine(k)] : [])).flatMap((b) => (b ? [fingerprint(b)] : [])));
}

/** Runs when asked in Desktop Settings. The result goes to that window only. */
export async function checkDiskKeys(): Promise<{ folder: string; exists: boolean; keys: DiskKeyView[]; links: string[]; truncated: boolean; locked: boolean }> {
  const scan = await scanSshFolder(sshDir());
  const known = await vaultFingerprints();
  found = scan.keys;
  return {
    folder: tilde(scan.folder),
    exists: scan.exists,
    links: scan.links.slice(0, 50),
    truncated: scan.truncated,
    locked: !known,
    keys: scan.keys.map((k, id) => ({ ...k, path: tilde(k.path), id, inVault: known && k.fingerprint ? known.has(k.fingerprint) : null })),
  };
}

/** Imports one found key into the vault. Its text leaves this process only now, for the vault page to encrypt. */
export async function importDiskKey(id: unknown): Promise<void> {
  const k = typeof id === "number" ? found[id] : undefined;
  if (!k) throw new Error(t("Check the folder again first."));
  if (vaultState().phase !== "unlocked") throw new Error(t("Unlock OpenPassword first."));
  const now = await readDiskKey(k.path, sshDir());
  if (!now || now.key.fingerprint !== k.fingerprint) throw new Error(t("The file has changed. Check the folder again."));
  if (now.key.encrypted) throw new Error(t("This key has a passphrase, which OpenPassword's agent can't use."));
  const r = await askPage<{ ok?: unknown; error?: unknown }>({ type: "save-ssh-key", title: k.comment || path.basename(k.path), privateKey: now.text }, 20_000);
  if (r?.ok !== true) throw new Error(typeof r?.error === "string" ? r.error : t("Couldn't save the key."));
}

// ── start-up ───────────────────────────────────────────

let timer: ReturnType<typeof setTimeout> | null = null;
function refreshSoon() {
  if (!settings().sshHostConfig) return;
  if (timer) clearTimeout(timer);
  timer = setTimeout(() => void writeSshHostConfig().then(() => settingsEvents.emit("ssh-hosts")), 300);
}

export function initSshHosts() {
  settingsEvents.on("change", (next: { sshHostConfig: boolean; sshSharedHosts: string[] }, prev: { sshHostConfig: boolean; sshSharedHosts: string[] }) => {
    if (next.sshHostConfig !== prev.sshHostConfig || next.sshSharedHosts.join() !== prev.sshSharedHosts.join()) void writeSshHostConfig().then(() => settingsEvents.emit("ssh-hosts"));
  });
  type State = { phase: string; sshHosts?: string; travelMode?: boolean };
  pageEvents.on("state", (s: State, prev: State) => {
    if (s.phase !== "unlocked") hosts = [];
    // Travel Mode: the hidden vaults' servers leave the file at once
    if (s.phase !== prev.phase || s.sshHosts !== prev.sshHosts || s.travelMode !== prev.travelMode) refreshSoon();
  });
}
