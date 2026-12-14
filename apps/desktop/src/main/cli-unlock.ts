/**
 * "Unlock opw with OpenPassword" (off by default, macOS and Linux): while the app is unlocked, `opw signin` can be
 * approved here (Touch ID or a dialog) instead of typing the account password. The threat model is in README →
 * "Unlocking opw"; in short:
 *
 *  - Unix socket ~/.openpassword/desktop.sock, mode 0600 in a 0700 folder: only this user's programs can ask.
 *  - Every request is approved on screen, naming the program asking (from lsof / ss, not from what it says about
 *    itself). A program that can't be identified, or a connection shared by several processes, is refused.
 *  - It gets the account key and nothing else: no password, Secret Key or server session. opw can only use it for an
 *    account it has already signed in to with password and two-factor.
 *  - The session opw makes with it needs a second secret held only here, which is forgotten on lock, sign-out, quit or
 *    when the setting is turned off.
 *
 * Not on Windows: Node can neither restrict a named pipe to this user nor tell who is on the other end of it.
 */
import { chmodSync, existsSync, lstatSync, mkdirSync, rmSync } from "node:fs";
import net from "node:net";
import path from "node:path";
import { app, dialog, systemPreferences } from "electron";
import { t } from "@openpassword/core/i18n/index";
import { CLI_PROTOCOL, Grants, MAX_REQUEST_BYTES, Throttle, parseCliRequest, type CliRefusal, type CliRequest, type CliResponse } from "../shared/cli-unlock.ts";
import { originOf } from "../shared/links.ts";
import { isTestMode } from "./env.ts";
import { openPasswordDir } from "./home-dir.ts";
import { askPage, pageEvents, vaultState } from "./page-bridge.ts";
import { executableOf, peerPids, processChain } from "./peer.ts";
import { settings, settingsEvents } from "./settings.ts";

const grants = new Grants();
const throttle = new Throttle();
/** moves on at every lock: an approval given before it counts for nothing */
let epoch = 0;
let prompting = false;

let server: net.Server | null = null;
let currentPath: string | null = null;
let startError: string | null = null;
const connections = new Set<net.Socket>();

export const cliUnlockSupported = () => process.platform !== "win32";

export function socketPath(): string {
  if (isTestMode()) return process.env.OPENPASSWORD_DESKTOP_TEST_CLI_SOCKET || path.join(openPasswordDir(), "desktop.sock");
  return path.join(openPasswordDir(), app.isPackaged ? "desktop.sock" : "desktop-dev.sock");
}

/** Ends every session opw made through the app (lock, sign-out, the setting turned off). */
export function forgetCliGrants() {
  epoch++;
  grants.clear();
}

interface Caller {
  pid: number;
  exe: string;
  app?: string;
}

/** One process, and one we can name; anything else is refused. */
async function identify(socket: net.Socket): Promise<Caller | null> {
  const pids = await peerPids(socket);
  if (pids.length !== 1 || pids[0] === process.pid) return null;
  const exe = await executableOf(pids[0]);
  if (!exe) return null;
  return { pid: pids[0], exe, app: (await processChain(pids[0])).app };
}

/** Development/test only: what was asked. */
export const cliUnlockLog: { program: string; app?: string; email: string; approved: boolean }[] = [];
let testKey: string | null = null;
/** Development/test only: the account key instead of asking the vault page (an older server build). */
export function setCliTestKey(key: string | null) {
  if (isTestMode()) testKey = key;
}

/** `email`: the account the app itself is signed in to — nothing the caller sends is put in the question. */
async function askPerson(caller: Caller, email: string): Promise<boolean> {
  const name = path.basename(caller.exe);
  const who = caller.app ? `“${name}” (${caller.app})` : `“${name}”`;
  const test = isTestMode() ? process.env.OPENPASSWORD_DESKTOP_TEST_CLI_APPROVAL : undefined;
  if (test) {
    const approved = test === "approve";
    cliUnlockLog.push({ program: caller.exe, app: caller.app, email, approved });
    return approved;
  }
  if (process.platform === "darwin" && systemPreferences.canPromptTouchID()) {
    return systemPreferences
      .promptTouchID(t("let {client} ({path}) open all the vaults of {email}. Approve only if you just ran “opw signin”", { client: who, path: caller.exe, email }))
      .then(() => true)
      .catch(() => false);
  }
  app.focus({ steal: true });
  const r = await dialog.showMessageBox({
    type: "warning",
    title: "OpenPassword",
    message: t("Let {client} open your vaults?", { client: who }),
    detail: [
      t("Program: {path}", { path: caller.exe }),
      t("Account: {email}", { email }),
      "",
      t("It gets your account key: the same access as typing your password into it."),
      t("Approve only if you just ran “opw signin” yourself. OpenPassword can't check what the program really is."),
    ].join("\n"),
    // Return and Escape refuse
    buttons: [t("Deny"), t("Approve")],
    defaultId: 0,
    cancelId: 0,
  });
  return r.response === 1;
}

/** Why this request can't be served right now, or null. */
function refusal(req: Extract<CliRequest, { op: "unlock" }>): CliRefusal | null {
  if (!settings().cliUnlock) return "disabled";
  const state = vaultState();
  if (state.phase !== "unlocked") return "locked";
  if (state.userId !== req.userId || originOf(req.server) !== settings().serverUrl) return "account";
  // single sign-on accounts aren't supported by opw
  return state.authMethod === "password" ? null : "unsupported";
}

async function accountKey(userId: string): Promise<string | null> {
  const key = testKey ?? (await askPage<unknown>({ type: "cli-unlock-key", userId }).catch(() => null));
  return typeof key === "string" && /^[A-Za-z0-9+/]{43}=$/.test(key) ? key : null;
}

const no = (code: CliRefusal): CliResponse => ({ v: CLI_PROTOCOL, ok: false, code });

async function unlock(req: Extract<CliRequest, { op: "unlock" }>, socket: net.Socket): Promise<CliResponse> {
  const early = refusal(req);
  if (early) return no(early);
  if (throttle.blocked()) return no("throttled");
  // one question at a time, and none queued behind it
  if (prompting) return no("busy");
  prompting = true;
  try {
    const caller = await identify(socket);
    if (!caller) return no("unidentified");
    const since = epoch;
    if (socket.destroyed) return no("denied");
    if (!(await askPerson(caller, vaultState().email ?? ""))) {
      throttle.denied();
      return no("denied");
    }
    // the question can sit there for a long time: check everything again
    const still = await identify(socket);
    if (!still || still.pid !== caller.pid || still.exe !== caller.exe) return no("unidentified");
    if (socket.destroyed || epoch !== since) return no("locked");
    const late = refusal(req);
    if (late) return no(late);
    const key = await accountKey(req.userId);
    if (!key) return no("unsupported");
    if (epoch !== since) return no("locked");
    throttle.approved();
    return { v: CLI_PROTOCOL, ok: true, key, grant: grants.create() };
  } finally {
    prompting = false;
  }
}

async function answer(line: string, socket: net.Socket): Promise<CliResponse> {
  const req = parseCliRequest(line);
  if (!req) return no("invalid");
  if (req.op === "unlock") return unlock(req, socket);
  if (req.op === "revoke") {
    grants.revoke(req.id);
    return { v: CLI_PROTOCOL, ok: true };
  }
  // no prompt: this half opens nothing without the session secret the approved shell holds
  const secret = vaultState().phase === "unlocked" ? grants.get(req.id) : null;
  return secret ? { v: CLI_PROTOCOL, ok: true, secret } : no("revoked");
}

function serve(socket: net.Socket) {
  connections.add(socket);
  let buf = "";
  let answered = false;
  const patience = setTimeout(() => socket.destroy(), 5000);
  socket.setEncoding("utf8");
  socket.on("data", (d: string) => {
    if (answered) return;
    buf += d;
    const end = buf.indexOf("\n");
    if (end < 0) {
      if (buf.length > MAX_REQUEST_BYTES) socket.destroy();
      return;
    }
    answered = true;
    clearTimeout(patience);
    void answer(buf.slice(0, end), socket)
      .catch(() => no("invalid"))
      .then((r) => !socket.destroyed && socket.end(`${JSON.stringify(r)}\n`));
  });
  socket.on("error", () => socket.destroy());
  socket.on("close", () => {
    clearTimeout(patience);
    connections.delete(socket);
  });
}

async function start(file: string) {
  if (server?.listening && currentPath === file) return;
  await stop();
  const dir = path.dirname(file);
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  const st = lstatSync(dir);
  if (!st.isDirectory() || st.uid !== process.getuid!()) throw new Error(t("{path} isn't a folder of yours.", { path: dir }));
  if (st.mode & 0o077) chmodSync(dir, 0o700);
  if (existsSync(file)) {
    if (!lstatSync(file).isSocket()) throw new Error(t("{path} exists and isn't a socket", { path: file }));
    const alive = await new Promise<boolean>((r) => {
      const c = net.connect(file, () => (c.end(), r(true)));
      c.on("error", () => r(false));
    });
    if (alive) throw new Error(t("Another OpenPassword app is already using this socket."));
    rmSync(file);
  }
  const s = net.createServer(serve);
  await new Promise<void>((resolve, reject) => {
    s.once("error", reject);
    s.listen(file, () => resolve());
  });
  chmodSync(file, 0o600);
  server = s;
  currentPath = file;
}

function removeSocket() {
  if (currentPath && existsSync(currentPath) && lstatSync(currentPath).isSocket()) rmSync(currentPath);
  currentPath = null;
}

async function stop() {
  forgetCliGrants();
  const s = server;
  server = null;
  for (const c of connections) c.destroy();
  if (s) await new Promise<void>((r) => s.close(() => r()));
  removeSocket();
}

/** on quit: at once */
export function shutdownCliUnlock() {
  forgetCliGrants();
  server?.close();
  server = null;
  removeSocket();
}

/** one change at a time (off and on again in quick succession) */
let applying: Promise<void> = Promise.resolve();
function apply() {
  applying = applying.then(async () => {
    try {
      if (settings().cliUnlock && cliUnlockSupported()) await start(socketPath());
      else await stop();
      startError = null;
    } catch (e) {
      startError = e instanceof Error ? e.message : String(e);
    }
    settingsEvents.emit("cli-unlock-status");
  });
}

export interface CliUnlockStatus {
  supported: boolean;
  enabled: boolean;
  running: boolean;
  socketPath: string;
  error: string | null;
}

export const cliUnlockStatus = (): CliUnlockStatus => ({
  supported: cliUnlockSupported(),
  enabled: settings().cliUnlock,
  running: !!server?.listening,
  socketPath: currentPath ?? socketPath(),
  error: startError,
});

export function initCliUnlock() {
  apply();
  settingsEvents.on("change", (next: { cliUnlock: boolean }, prev: { cliUnlock: boolean }) => {
    if (next.cliUnlock !== prev.cliUnlock) apply();
  });
  pageEvents.on("state", (s: { phase: string; userId: string | null }, prev: { phase: string; userId: string | null }) => {
    if (prev.phase === "unlocked" && (s.phase !== "unlocked" || s.userId !== prev.userId)) forgetCliGrants();
  });
}
