import { execFile } from "node:child_process";
import { chmodSync, existsSync, lstatSync, mkdirSync, rmSync } from "node:fs";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { app, dialog, systemPreferences } from "electron";
import { AGENT, agentSign, sshString, blobFromPublicKeyLine, describeSignData, fingerprint, frame, identitiesAnswer, parsePrivateKey, parseSignRequest, takeMessages, SshKeyError } from "../shared/ssh-keys.ts";
import { ssPeerPid } from "../shared/unix-peer.ts";
import { isTestMode } from "./env.ts";
import { t } from "@openpassword/core/i18n/index";

/**
 * The OpenPassword SSH agent: serves the SSH Key items of the unlocked vault to ssh, git and anything else that
 * speaks the agent protocol (SSH_AUTH_SOCK / IdentityAgent), without the private keys ever being written to disk.
 *
 *  - Unix socket ~/.openpassword/agent.sock (macOS, Linux; mode 0600 in a 0700 folder), named pipe
 *    \\.\pipe\openssh-ssh-agent on Windows (untested: built on macOS).
 *  - Listing keys needs the vault unlocked (the app window comes forward to unlock). Each signature needs the
 *    person's approval: Touch ID (macOS) or a confirmation dialog, naming the app asking and what for. An approval
 *    can be remembered for that app until OpenPassword locks.
 *  - Private keys are asked from the vault page for each signature and dropped right after; nothing is cached.
 *  - The agent is read-only: adding/removing keys, locking the agent etc. are refused.
 */

export interface AgentKey {
  itemId: string;
  title: string;
  /** "ssh-ed25519 AAAA… comment" */
  publicKey: string;
}

export interface KeySource {
  /** null: locked (waits for unlock first) */
  list(): Promise<AgentKey[] | null>;
  privateKey(itemId: string): Promise<string | null>;
  /** brings the app forward and waits (bounded) until the vault is unlocked */
  waitUnlocked(): Promise<boolean>;
}

export interface Approval {
  client: ClientInfo;
  key: AgentKey;
  purpose: string;
}

export interface ClientInfo {
  /** e.g. "ssh", "git" */
  name: string;
  /** what started it, e.g. "Terminal", "Visual Studio Code" (macOS app bundles) */
  app?: string;
  /** identity used to remember an approval */
  id: string;
}

export type ApprovalMode = "app" | "always";

let server: net.Server | null = null;
let currentPath: string | null = null;
let source: KeySource | null = null;
let mode: ApprovalMode = "app";
const remembered = new Set<string>();

export const agentRunning = () => !!server?.listening;
export const agentSocketPath = () => currentPath;

export function defaultSocketPath(): string {
  if (isTestMode() && process.env.OPENPASSWORD_DESKTOP_TEST_SSH_SOCKET) return process.env.OPENPASSWORD_DESKTOP_TEST_SSH_SOCKET;
  if (process.platform === "win32") return "\\\\.\\pipe\\openssh-ssh-agent";
  return path.join(os.homedir(), ".openpassword", app.isPackaged ? "agent.sock" : "agent-dev.sock");
}

/** Forget remembered approvals (on lock and sign-out). */
export function forgetApprovals() {
  remembered.clear();
}

export function setApprovalMode(m: ApprovalMode) {
  mode = m;
  if (m === "always") remembered.clear();
}

// ── who is asking ──────────────────────────────────────

function run(cmd: string, args: string[]): Promise<string> {
  return new Promise((resolve) => execFile(cmd, args, { timeout: 3000, encoding: "utf8", maxBuffer: 8 * 1024 * 1024 }, (e, out) => resolve(e ? "" : String(out))));
}

async function processChain(pid: number): Promise<{ exe: string; app?: string }> {
  let exe = "";
  let appName: string | undefined;
  for (let p = pid, depth = 0; p > 1 && depth < 12; depth++) {
    const line = (await run("/bin/ps", ["-o", "ppid=,comm=", "-p", String(p)])).trim();
    const m = line.match(/^(\d+)\s+(.+)$/);
    if (!m) break;
    if (!exe) exe = m[2];
    const bundle = m[2].match(/\/([^/]+)\.app\/Contents\//);
    if (bundle && !appName) appName = bundle[1];
    p = Number(m[1]);
  }
  return { exe, app: appName };
}

/** Remembered per command and the app it runs in ("ssh-keygen" in Terminal), however it was started. */
async function clientInfo(pid: number): Promise<ClientInfo> {
  const chain = await processChain(pid);
  const name = path.basename(chain.exe || "") || t("An app");
  return { name, app: chain.app, id: chain.exe ? `${name}|${chain.app ?? ""}` : "unknown" };
}

/** Best effort: which process is on the other end of an agent connection. */
async function clientOf(socket: net.Socket): Promise<ClientInfo> {
  const unknown: ClientInfo = { name: t("An app"), id: "unknown" };
  const fd = (socket as unknown as { _handle?: { fd?: number } })._handle?.fd;
  try {
    if (process.platform === "darwin" && typeof fd === "number" && fd >= 0) {
      const ours = await run("/usr/sbin/lsof", ["-a", "-n", "-P", "-U", "-p", String(process.pid), "-F", "fd"]);
      const lines = ours.split("\n");
      const i = lines.indexOf(`f${fd}`);
      const addr = i >= 0 && lines[i + 1]?.startsWith("d") ? lines[i + 1].slice(1) : null;
      if (!addr) return unknown;
      const all = await run("/usr/sbin/lsof", ["-n", "-P", "-U", "-F", "pn"]);
      let pid = 0;
      for (const l of all.split("\n")) {
        if (l[0] === "p") pid = Number(l.slice(1));
        else if (l === `n->${addr}` && pid !== process.pid) {
          return await clientInfo(pid);
        }
      }
    } else if (process.platform === "linux" && typeof fd === "number" && fd >= 0) {
      const pid = ssPeerPid(await run("ss", ["-xpn"]), process.pid, fd);
      if (pid) return await clientInfo(pid);
    }
  } catch {
    /* fall through */
  }
  return unknown;
}

// ── approval ───────────────────────────────────────────

/** Development/test only: OPENPASSWORD_DESKTOP_TEST_SSH_APPROVAL=approve|deny|approve-remember replaces the prompt. */
export const approvalLog: Approval[] = [];

async function approve(a: Approval): Promise<boolean> {
  const rememberKey = `${a.client.id}|${a.key.itemId}`;
  // Every client that can't be identified looks the same, so an approval for one must not carry to the next.
  const rememberable = mode === "app" && a.client.id !== "unknown";
  if (rememberable && remembered.has(rememberKey)) return true;
  const who = a.client.app ? `“${a.client.name}” (${a.client.app})` : `“${a.client.name}”`;
  const test = isTestMode() ? process.env.OPENPASSWORD_DESKTOP_TEST_SSH_APPROVAL : undefined;
  let ok: boolean;
  let remember = rememberable;
  if (test) {
    approvalLog.push(a);
    ok = test.startsWith("approve");
    remember = remember && test === "approve-remember";
  } else if (process.platform === "darwin" && systemPreferences.canPromptTouchID()) {
    ok = await systemPreferences
      .promptTouchID(t("allow {client} to use the SSH key “{key}” to {purpose}", { client: who, key: a.key.title, purpose: a.purpose }))
      .then(() => true)
      .catch(() => false);
  } else {
    const r = await dialog.showMessageBox({
      type: "question",
      title: t("OpenPassword SSH agent"),
      message: t("Allow {client} to use the SSH key “{key}”?", { client: who, key: a.key.title }),
      detail: `${t("It wants to {purpose}.", { purpose: a.purpose })}\n${fingerprintOf(a.key)}`,
      buttons: [t("Allow"), t("Deny")],
      defaultId: 0,
      cancelId: 1,
      checkboxLabel: mode === "app" ? t("Remember for {client} until OpenPassword locks", { client: a.client.name }) : undefined,
      checkboxChecked: false,
    });
    ok = r.response === 0;
    remember = mode === "app" && r.checkboxChecked;
  }
  if (ok && remember) remembered.add(rememberKey);
  return ok;
}

function fingerprintOf(k: AgentKey): string {
  const blob = blobFromPublicKeyLine(k.publicKey);
  return blob ? fingerprint(blob) : "";
}

// ── protocol ───────────────────────────────────────────

let pendingApprovals: Promise<unknown> = Promise.resolve();

/** One approval prompt at a time: concurrent requests queue behind it. */
function serialized<T>(fn: () => Promise<T>): Promise<T> {
  const p = pendingApprovals.then(fn, fn);
  pendingApprovals = p.catch(() => {});
  return p;
}

async function keys(): Promise<AgentKey[]> {
  if (!source) return [];
  let list = await source.list();
  if (list === null && (await source.waitUnlocked())) list = await source.list();
  return list ?? [];
}

async function handle(type: number, body: Buffer, client: () => Promise<ClientInfo>): Promise<Buffer> {
  if (type === AGENT.REQUEST_IDENTITIES) {
    const list = await keys();
    return identitiesAnswer(list.flatMap((k) => {
      const blob = blobFromPublicKeyLine(k.publicKey);
      return blob ? [{ blob, comment: k.title }] : [];
    }));
  }
  if (type === AGENT.SIGN_REQUEST) {
    const req = parseSignRequest(body);
    const list = await keys();
    const key = list.find((k) => blobFromPublicKeyLine(k.publicKey)?.equals(req.blob));
    if (!key || !source) return frame(AGENT.FAILURE);
    const info = await client();
    const ok = await serialized(() => approve({ client: info, key, purpose: describeSignData(req.data) }));
    if (!ok) return frame(AGENT.FAILURE);
    const text = await source.privateKey(key.itemId);
    if (!text) return frame(AGENT.FAILURE);
    try {
      const k = parsePrivateKey(text);
      if (!k.publicBlob.equals(req.blob)) return frame(AGENT.FAILURE);
      return signResponse(agentSign(k, req.data, req.flags));
    } catch (e) {
      if (e instanceof SshKeyError) console.warn(`OpenPassword SSH agent: ${e.message}`);
      return frame(AGENT.FAILURE);
    }
  }
  // read-only agent: no adding/removing keys, no agent locking; unknown extensions are refused too
  return frame(AGENT.FAILURE);
}

/** SSH_AGENT_SIGN_RESPONSE: string signature */
const signResponse = (sig: Buffer) => frame(AGENT.SIGN_RESPONSE, sshString(sig));

function serve(socket: net.Socket) {
  let buf: Buffer = Buffer.alloc(0);
  let queue: Promise<void> = Promise.resolve();
  let who: Promise<ClientInfo> | null = null;
  const client = () => (who ??= clientOf(socket));
  socket.on("data", (d) => {
    buf = Buffer.concat([buf, d]);
    let msgs;
    try {
      ({ messages: msgs, rest: buf } = takeMessages(buf));
    } catch {
      socket.destroy();
      return;
    }
    for (const m of msgs) {
      queue = queue.then(async () => {
        const out = await handle(m.type, m.body, client).catch(() => frame(AGENT.FAILURE));
        if (!socket.destroyed) socket.write(out);
      });
    }
  });
  socket.on("error", () => socket.destroy());
}

export async function startAgent(src: KeySource, socketPath = defaultSocketPath()): Promise<void> {
  source = src;
  if (server?.listening && currentPath === socketPath) return;
  await stopAgent();
  if (process.platform !== "win32") {
    mkdirSync(path.dirname(socketPath), { recursive: true, mode: 0o700 });
    if (existsSync(socketPath)) {
      // a stale socket from an earlier run (never replace anything that isn't a socket)
      if (!lstatSync(socketPath).isSocket()) throw new Error(t("{path} exists and isn't a socket", { path: socketPath }));
      const alive = await new Promise<boolean>((r) => {
        const c = net.connect(socketPath, () => (c.end(), r(true)));
        c.on("error", () => r(false));
      });
      if (alive) throw new Error(t("Another SSH agent is already using this socket."));
      rmSync(socketPath);
    }
  }
  const s = net.createServer(serve);
  await new Promise<void>((resolve, reject) => {
    s.once("error", reject);
    s.listen(socketPath, () => resolve());
  });
  if (process.platform !== "win32") chmodSync(socketPath, 0o600);
  server = s;
  currentPath = socketPath;
}

export async function stopAgent(): Promise<void> {
  const s = server;
  server = null;
  if (s) await new Promise<void>((r) => s.close(() => r()));
  if (currentPath && process.platform !== "win32" && existsSync(currentPath) && lstatSync(currentPath).isSocket()) rmSync(currentPath);
  currentPath = null;
  remembered.clear();
}
