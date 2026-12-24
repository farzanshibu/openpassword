import { execFile } from "node:child_process";
import { chmodSync, existsSync, lstatSync, mkdirSync, rmSync } from "node:fs";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { app, dialog, systemPreferences } from "electron";
import { AGENT, agentSign, sshString, blobFromPublicKeyLine, describeSignData, fingerprint, frame, identitiesAnswer, parsePrivateKey, parseSignRequest, takeMessages, SshKeyError } from "../shared/ssh-keys.ts";
import { ApprovalMemory, approvalHours, originOfConnection, parseSessionBind, saysForwarding, type Origin } from "../shared/ssh-approvals.ts";
import type { SshApprovalMode } from "../shared/settings.ts";
import { isTestMode, testNumber } from "./env.ts";
import { executableOf, peerPids, processChain } from "./peer.ts";
import { recordSshActivity } from "./ssh-activity.ts";
import { t, tn } from "@openpassword/core/i18n/index";

/**
 * The OpenPassword SSH agent: serves the SSH Key items of the unlocked vault to ssh, git and anything else that
 * speaks the agent protocol (SSH_AUTH_SOCK / IdentityAgent), without the private keys ever being written to disk.
 *
 *  - Unix socket ~/.openpassword/agent.sock (macOS, Linux; mode 0600 in a 0700 folder), named pipe
 *    \\.\pipe\openssh-ssh-agent on Windows (untested: built on macOS).
 *  - Listing keys needs the vault unlocked (the app window comes forward to unlock). Each signature needs the
 *    person's approval: Touch ID (macOS) or a confirmation dialog, naming the app asking and what for. An approval
 *    can be remembered for that app, or for every app on this computer, until OpenPassword locks or for some hours at
 *    most (shared/ssh-approvals.ts).
 *  - Private keys are asked from the vault page for each signature and dropped right after; nothing is cached.
 *  - Which keys are offered, and in what order, can be limited by ~/.openpassword/ssh-agent.json (ssh.ts).
 *  - Every signature request is noted in the activity log (ssh-activity.ts): who, which key, what for, the answer.
 *  - The agent is read-only: adding/removing keys, locking the agent etc. are refused.
 */

export interface AgentKey {
  itemId: string;
  title: string;
  /** "ssh-ed25519 AAAA… comment" */
  publicKey: string;
  /** the vault it's in (absent with an older web app) */
  vaultId?: string;
  vault?: string;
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
  /** a connection of `ssh` or a relay can carry another computer's requests */
  origin: Origin;
}

export type ApprovalMode = SshApprovalMode;

let server: net.Server | null = null;
let currentPath: string | null = null;
let source: KeySource | null = null;
const remembered = new ApprovalMemory();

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

export function setApprovalMode(mode: ApprovalMode, allApps: boolean) {
  remembered.configure(mode, allApps);
}

// ── who is asking ──────────────────────────────────────

type Peer = Omit<ClientInfo, "origin"> & { bindingSsh: boolean | null };

/** ssh program → does its version say when it forwards a connection? */
const sshVersions = new Map<string, Promise<boolean | null>>();
function bindingSsh(exe: string): Promise<boolean | null> {
  let v = sshVersions.get(exe);
  if (!v) {
    // `ssh -V` prints to stderr
    v = new Promise((resolve) => execFile(exe, ["-V"], { timeout: 3000, encoding: "utf8" }, (_e, out, err) => resolve(saysForwarding(`${out}${err}`))));
    sshVersions.set(exe, v);
  }
  return v;
}

/** Remembered per command and the app it runs in ("ssh-keygen" in Terminal), however it was started. */
async function clientInfo(pid: number): Promise<Peer> {
  const chain = await processChain(pid);
  const name = path.basename(chain.exe || "") || t("An app");
  const exe = name === "ssh" ? await executableOf(pid) : "";
  return { name, app: chain.app, id: chain.exe ? `${name}|${chain.app ?? ""}` : "unknown", bindingSsh: path.basename(exe) === "ssh" ? await bindingSsh(exe) : null };
}

/** Best effort: which process is on the other end of an agent connection. */
async function clientOf(socket: net.Socket): Promise<Peer> {
  const [pid] = await peerPids(socket);
  return pid ? clientInfo(pid) : { name: t("An app"), id: "unknown", bindingSsh: null };
}

// ── approval ───────────────────────────────────────────

/** Development/test only: OPENPASSWORD_DESKTOP_TEST_SSH_APPROVAL=approve|deny|approve-remember replaces the prompt. */
export const approvalLog: Approval[] = [];

/** The question for Touch ID, which has no checkbox: with "Once for all apps" it says that approving covers them all. */
function touchIdText(who: string, a: Approval, scope: "once" | "app" | "all"): string {
  const args = { client: who, key: a.key.title, purpose: a.purpose };
  if (scope !== "all") return t("allow {client} to use the SSH key “{key}” to {purpose}", args);
  const hours = approvalHours(remembered.mode);
  return hours
    ? tn("allow all apps to use the SSH key “{key}” for {count} hour. {client} wants to {purpose}", "allow all apps to use the SSH key “{key}” for {count} hours. {client} wants to {purpose}", hours, args)
    : t("allow all apps to use the SSH key “{key}” until OpenPassword locks. {client} wants to {purpose}", args);
}

function rememberLabel(a: Approval, scope: "once" | "app" | "all"): string | undefined {
  if (scope === "once") return undefined;
  const hours = approvalHours(remembered.mode);
  if (scope === "all")
    return hours ? tn("Allow this key for all apps for {count} hour, or until OpenPassword locks", "Allow this key for all apps for {count} hours, or until OpenPassword locks", hours) : t("Allow this key for all apps until OpenPassword locks");
  return hours ? tn("Remember for {client} for {count} hour, or until OpenPassword locks", "Remember for {client} for {count} hours, or until OpenPassword locks", hours, { client: a.client.name }) : t("Remember for {client} until OpenPassword locks", { client: a.client.name });
}

async function approve(a: Approval): Promise<{ ok: boolean; remembered: boolean }> {
  // Every client that can't be identified looks the same, so an approval for one must not carry to the next.
  const scope = remembered.scope(a.client);
  if (remembered.covers(a.client, a.key.itemId)) return { ok: true, remembered: true };
  const who = a.client.app ? `“${a.client.name}” (${a.client.app})` : `“${a.client.name}”`;
  const test = isTestMode() ? process.env.OPENPASSWORD_DESKTOP_TEST_SSH_APPROVAL : undefined;
  let ok: boolean;
  let remember = scope !== "once";
  if (test) {
    approvalLog.push(a);
    ok = test.startsWith("approve");
    remember = remember && test === "approve-remember";
  } else if (process.platform === "darwin" && systemPreferences.canPromptTouchID()) {
    ok = await systemPreferences
      .promptTouchID(touchIdText(who, a, scope))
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
      checkboxLabel: rememberLabel(a, scope),
      checkboxChecked: false,
    });
    ok = r.response === 0;
    remember &&= r.checkboxChecked;
  }
  if (ok && remember) remembered.remember(a.client, a.key.itemId, Date.now(), testNumber("OPENPASSWORD_DESKTOP_TEST_SSH_HOUR_MS", 3600_000));
  return { ok, remembered: false };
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
    const what = describeSignData(req.data);
    const purpose = info.origin === "forwarded" ? t("{purpose}, asked by a server you're connected to", { purpose: what }) : what;
    const answer = await serialized(() => approve({ client: info, key, purpose }));
    const log = (result: "allowed" | "denied" | "failed") =>
      recordSshActivity({ at: Date.now(), client: info.name, app: info.app, key: key.title, fingerprint: fingerprintOf(key), purpose, result, remembered: answer.remembered });
    if (!answer.ok) {
      log("denied");
      return frame(AGENT.FAILURE);
    }
    try {
      const text = await source.privateKey(key.itemId);
      const k = text ? parsePrivateKey(text) : null;
      if (!k || !k.publicBlob.equals(req.blob)) {
        log("failed");
        return frame(AGENT.FAILURE);
      }
      const response = signResponse(agentSign(k, req.data, req.flags));
      log("allowed");
      return response;
    } catch (e) {
      if (e instanceof SshKeyError) console.warn(`OpenPassword SSH agent: ${e.message}`);
      log("failed");
      return frame(AGENT.FAILURE);
    }
  }
  // read-only agent: no adding/removing keys, no agent locking; extensions are refused too (session-bind is only read,
  // in serve(): ssh goes on without an answer)
  return frame(AGENT.FAILURE);
}

/** SSH_AGENT_SIGN_RESPONSE: string signature */
const signResponse = (sig: Buffer) => frame(AGENT.SIGN_RESPONSE, sshString(sig));

function serve(socket: net.Socket) {
  let buf: Buffer = Buffer.alloc(0);
  let queue: Promise<void> = Promise.resolve();
  let who: Promise<Peer> | null = null;
  const binds: { forwarding: boolean }[] = [];
  const client = async (): Promise<ClientInfo> => {
    const { bindingSsh, ...info } = await (who ??= clientOf(socket));
    return { ...info, origin: originOfConnection(info.name, binds, bindingSsh) };
  };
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
        const bind = m.type === AGENT.EXTENSION ? parseSessionBind(m.body) : null;
        // one that says "forwarding" is never dropped, however many came before
        if (bind && (bind.forwarding || !binds.length)) binds.push(bind);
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
