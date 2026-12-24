/**
 * "Unlock browsers with OpenPassword" (off by default, macOS and Linux): the browser extension asks this app for the
 * account key instead of the account password. The threat model is in README → "Unlocking browsers"; in short:
 *
 *  - Unix socket ~/.openpassword/browser.sock, mode 0600 in a 0700 folder: only this user's programs can connect. The
 *    browser reaches it through a relay named in its native-messaging host manifest, which lists only our extension ids.
 *  - A browser is connected once, on screen: the program is identified (the relay's parent process, and on macOS its
 *    signature), and the person compares a code that ties the app to a key kept inside that extension.
 *  - Every unlock is approved on screen too: Touch ID, else a question whose default is Deny. It must be signed by that
 *    key and come from the same program. The account key is encrypted to the extension, so nothing on the way can read it.
 *  - It's released only while the app is unlocked, or with the app's own Touch ID unlock.
 *  - The browser locks when this app locks, signs out or quits, or the setting is turned off.
 *  - Stored: which browsers are connected (public keys and program names). No secret is written to disk.
 *
 * Not on Windows, for the reasons cli-unlock.ts gives: Node can neither restrict a named pipe to this user nor tell who
 * is on the other end of it.
 */
import { execFile } from "node:child_process";
import { chmodSync, existsSync, lstatSync, mkdirSync, readFileSync, renameSync, rmSync, writeFileSync } from "node:fs";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { app, dialog, systemPreferences, type BrowserWindow } from "electron";
import { t } from "@openpassword/core/i18n/index";
import {
  FrameReader,
  HOST_NAME,
  appBundle,
  browserId,
  browserPlaces,
  commitment,
  frame,
  hostManifest,
  isExtensionId,
  pairingCode,
  parseBridgeRequest,
  random32,
  readBrowsers,
  relayScript,
  resumeText,
  sameProgram,
  sealKey,
  teamRequirement,
  unlockText,
  verified,
  type BridgeRefusal,
  type BridgeReply,
  type BridgeRequest,
  type BrowserPlace,
  type ConnectedBrowser,
} from "../shared/browser-bridge.ts";
import { Grants, Throttle } from "../shared/cli-unlock.ts";
import { originOf } from "../shared/links.ts";
import { biometricUnlockKind, unlockWithBiometric } from "./biometric.ts";
import { isTestMode } from "./env.ts";
import { openPasswordDir } from "./home-dir.ts";
import { askPage, pageEvents, vaultState } from "./page-bridge.ts";
import { executableOf, peerPids, run } from "./peer.ts";
import { patchSettings, settings, settingsEvents } from "./settings.ts";
import { readJson, writeJson } from "./store.ts";

const FILE = "browsers.json";
const grants = new Grants();
const throttle = new Throttle();
/** moves on at every lock: an approval given before it counts for nothing */
let epoch = 0;
let prompting = false;

let server: net.Server | null = null;
let currentPath: string | null = null;
let startError: string | null = null;
const connections = new Set<net.Socket>();
/** connections of browsers this app unlocked: they hear about the lock */
const unlockedBy = new Map<net.Socket, { grant: string; browser: string }>();

export const browserUnlockSupported = () => process.platform !== "win32";

export function browserSocketPath(): string {
  if (isTestMode()) return process.env.OPENPASSWORD_DESKTOP_TEST_BROWSER_SOCKET || path.join(openPasswordDir(), "browser.sock");
  return path.join(openPasswordDir(), app.isPackaged ? "browser.sock" : "browser-dev.sock");
}

const connected = () => readBrowsers(readJson(FILE));
const saveConnected = (browsers: ConnectedBrowser[]) => {
  writeJson(FILE, { browsers });
  changed();
};
const changed = () => settingsEvents.emit("browser-unlock-status");

/** Locks the browsers this app unlocked (lock, sign-out, quit, the setting turned off); `browser`: only that one. */
export function endBrowserSessions(browser?: string) {
  if (!browser) {
    epoch++;
    grants.clear();
  }
  for (const [socket, s] of unlockedBy) {
    if (browser && s.browser !== browser) continue;
    grants.revoke(s.grant);
    unlockedBy.delete(socket);
    socket.end(frame({ op: "lock" }));
  }
}

// ───────────── who is asking ─────────────

interface Caller {
  relay: number;
  /** the browser's process: the one that started the relay */
  pid: number;
  exe: string;
  name: string;
  /** macOS: the Apple team that signed it, and the signer's name */
  team: string | null;
  signer: string | null;
  /** it can't be checked because its app was updated while it runs: the team that signed the app there now */
  updatedTeam?: string | null;
}

/** What macOS says about a running program's signature: its team when it's valid, else nothing. */
async function signature(pid: number, exe: string): Promise<Pick<Caller, "team" | "signer" | "updatedTeam">> {
  const none = { team: null, signer: null };
  if (process.platform !== "darwin") return none;
  const codesign = (args: string[], timeout = 5000) =>
    new Promise<{ ok: boolean; err: string }>((resolve) => execFile("/usr/bin/codesign", args, { timeout, encoding: "utf8" }, (e, _out, err) => resolve({ ok: !e, err: String(err) })));
  const signedBy = async (what: string) => {
    const { err } = await codesign(["-dv", "--verbose=2", what]);
    const team = err.match(/^TeamIdentifier=([A-Z0-9]{10})$/m)?.[1] ?? null;
    return { team, signer: team ? (err.match(/^Authority=(?:Developer ID Application|Apple Distribution|Apple Development): (.+?)(?: \([A-Z0-9]+\))?$/m)?.[1] ?? null) : null };
  };
  // (a number is a process, checked as it runs and against its files)
  const running = await codesign(["--verify", "--verbose=2", String(pid)]);
  if (running.ok) return signedBy(String(pid));
  // The files are others than the ones it was started from, or gone. The program's own word isn't used for anything:
  // sameProgram() wants the app it runs from to be the approved one.
  const app = appBundle(exe);
  if (!app || !(/: dynamically valid$/m.test(running.err) || /No such file/.test(running.err))) return none;
  const { team } = await signedBy(app);
  return team && (await codesign(["--verify", `-R=${teamRequirement(team)}`, app], 20_000)).ok ? { ...none, updatedTeam: team } : none;
}

const parentOf = async (pid: number): Promise<number> => Number((await run("/bin/ps", ["-o", "ppid=", "-p", String(pid)])).trim()) || 0;

/** One relay, and the program that started it; anything we can't tell is refused. */
async function identify(socket: net.Socket): Promise<Caller | null> {
  const pids = await peerPids(socket);
  if (pids.length !== 1 || pids[0] === process.pid) return null;
  const relay = pids[0];
  let pid = await parentOf(relay);
  let exe = pid > 1 ? await executableOf(pid) : "";
  // an AppImage puts its own starter in between
  for (let i = 0; i < 4 && process.platform === "linux" && exe && (exe === process.execPath || /\/(ba|da)?sh$/.test(exe) || exe === process.env.APPIMAGE); i++) {
    pid = await parentOf(pid);
    exe = pid > 1 ? await executableOf(pid) : "";
  }
  if (!exe) return null;
  const bundle = exe.match(/\/([^/]+)\.app\/Contents\//);
  return { relay, pid, exe, name: bundle?.[1] ?? path.basename(exe), ...(await signature(pid, exe)) };
}

/** Still the same process at the other end after the person took their time. */
async function stillThere(socket: net.Socket, was: Caller): Promise<boolean> {
  const now = socket.destroyed ? null : await identify(socket);
  return !!now && now.relay === was.relay && now.pid === was.pid && now.exe === was.exe && (now.team === was.team || sameProgram(was, now));
}

/** Development/test only: what was asked. */
export const browserUnlockLog: { what: "connect" | "unlock"; program: string; code?: string; approved: boolean }[] = [];
let testKey: string | null = null;
/** Development/test only: the account key instead of asking the vault page. */
export function setBrowserTestKey(key: string | null) {
  if (isTestMode()) testKey = key;
}

const testAnswer = () => (isTestMode() ? process.env.OPENPASSWORD_DESKTOP_TEST_BROWSER_APPROVAL : undefined);

const signedLine = (c: Pick<Caller, "signer" | "team" | "updatedTeam">) =>
  c.updatedTeam ? t("It was updated since it was opened. The app there now is signed by the same developer ({team}).", { team: c.updatedTeam }) : c.team ? t("Signed by: {name} ({team})", { name: c.signer ?? "?", team: c.team }) : process.platform === "darwin" ? t("Not signed: OpenPassword can't tell who made this program.") : "";

async function question(what: "connect" | "unlock", c: Caller, message: string, lines: string[], yes: string, code?: string): Promise<boolean> {
  const test = testAnswer();
  if (test) {
    const approved = test === "approve";
    browserUnlockLog.push({ what, program: c.exe, code, approved });
    return approved;
  }
  app.focus({ steal: true });
  const r = await dialog.showMessageBox({
    type: "warning",
    title: "OpenPassword",
    message,
    detail: [t("Program: {path}", { path: c.exe }), signedLine(c), ...lines].filter((l, i, all) => l || (i > 0 && all[i - 1])).join("\n"),
    // Return and Escape refuse
    buttons: [t("Deny"), yes],
    defaultId: 0,
    cancelId: 0,
  });
  return r.response === 1;
}

/** Runs a question to the person: one at a time, none queued behind it, and quiet for a while after a denial. */
async function onePrompt(fn: () => Promise<BridgeReply>): Promise<BridgeReply> {
  if (throttle.blocked()) return no("throttled");
  if (prompting) return no("busy");
  prompting = true;
  try {
    return await fn();
  } finally {
    prompting = false;
  }
}

const no = (code: BridgeRefusal): BridgeReply => ({ op: "refused", code });

// ───────────── connecting a browser ─────────────

/** `code`: the digits the extension shows, if nobody is in between. */
const connect = (key: string, code: string, socket: net.Socket): Promise<BridgeReply> =>
  onePrompt(async () => {
    if (vaultState().phase !== "unlocked") return no("locked");
    const since = epoch;
    const caller = await identify(socket);
    // (one that was updated while it runs can be told again once it's restarted)
    if (!caller || caller.updatedTeam) return no("unidentified");
    const ok = await question(
      "connect",
      caller,
      t("Connect {browser} to OpenPassword?", { browser: caller.name }),
      ["", t("Code: {code}", { code }), "", t("Connect only if you just asked for it in the OpenPassword extension, and the extension shows this same code. The browser can then ask this app to unlock it.")],
      t("The Codes Match"),
      code,
    );
    if (!ok) {
      throttle.denied();
      return no("denied");
    }
    if (!(await stillThere(socket, caller))) return no("unidentified");
    if (epoch !== since || !settings().browserUnlock) return no("locked");
    throttle.approved();
    const id = browserId(key);
    saveConnected([...connected().filter((b) => b.id !== id), { id, key, name: caller.name, exe: caller.exe, team: caller.team, at: Date.now() }].slice(-50));
    return { op: "paired", browser: id };
  });

export function forgetBrowser(id: unknown) {
  if (typeof id !== "string") return;
  endBrowserSessions(id);
  saveConnected(connected().filter((b) => b.id !== id));
}

// ───────────── unlocking ─────────────

const KEY_RE = /^[A-Za-z0-9+/]{43}=$/; // 32 bytes, base64

/**
 * Why this account's key can't be asked for right now, or null. `locked` is fine when the app's own Touch ID unlock can
 * open it.
 */
function refusal(req: Extract<BridgeRequest, { op: "unlock" }>): BridgeRefusal | null {
  const s = settings();
  if (!s.browserUnlock) return "disabled";
  if (originOf(req.server) !== s.serverUrl) return "account";
  const state = vaultState();
  if (state.phase === "unlocked") return state.userId !== req.userId ? "account" : state.authMethod === "password" ? null : "unsupported";
  return biometricUnlockKind(s.serverUrl, req.userId) ? null : "locked";
}

const unlock = async (req: Extract<BridgeRequest, { op: "unlock" }>, challenge: string, socket: net.Socket): Promise<BridgeReply> => {
  const early = refusal(req);
  if (early) return no(early);
  const browser = connected().find((b) => b.id === req.browser);
  if (!browser || !(await verified(browser.key, req.sig, unlockText(challenge, req)))) return no("unknown");
  return onePrompt(async () => {
    const caller = await identify(socket);
    if (!caller) return no("unidentified");
    if (!sameProgram(browser, caller)) return no("changed");
    const since = epoch;
    const wasUnlocked = vaultState().phase === "unlocked";
    let key: string | null = null;
    if (wasUnlocked) {
      const email = vaultState().email ?? "";
      const ok =
        !testAnswer() && process.platform === "darwin" && systemPreferences.canPromptTouchID()
          ? await systemPreferences.promptTouchID(t("unlock OpenPassword in {browser} for {email}", { browser: caller.name, email })).then(() => true, () => false)
          : await question("unlock", caller, t("Unlock OpenPassword in {browser}?", { browser: caller.name }), [t("Account: {email}", { email }), "", t("Approve only if you just asked for this in the browser.")], t("Unlock"));
      if (!ok) {
        throttle.denied();
        return no("denied");
      }
    } else {
      // the app is locked: its own Touch ID unlock, which this account has turned on
      key = await unlockWithBiometric(settings().serverUrl!, req.userId, t("unlock OpenPassword in {browser}", { browser: caller.name }));
      if (!key) {
        throttle.denied();
        return no("denied");
      }
    }
    // the question can sit there for a long time: check everything again
    if (!(await stillThere(socket, caller))) return no("unidentified");
    if (epoch !== since) return no("locked");
    const late = refusal(req);
    if (late) return no(late);
    if (!connected().some((b) => b.id === browser.id)) return no("unknown");
    key ??= testKey ?? (await askPage<string | null>({ type: "cli-unlock-key", userId: req.userId }).catch(() => null));
    if (typeof key !== "string" || !KEY_RE.test(key)) return no("unsupported");
    const raw = Buffer.from(key, "base64");
    const sealed = await sealKey(raw, challenge, req).finally(() => raw.fill(0));
    if (epoch !== since || socket.destroyed) return no("locked");
    throttle.approved();
    const grant = grants.create().id;
    unlockedBy.set(socket, { grant, browser: browser.id });
    return { op: "key", ...sealed, grant };
  });
};

/** The browser's background was restarted: does its session still stand? Nothing is handed over. */
async function resume(req: Extract<BridgeRequest, { op: "resume" }>, challenge: string, socket: net.Socket): Promise<BridgeReply> {
  const browser = connected().find((b) => b.id === req.browser);
  if (!settings().browserUnlock || !browser || !(await verified(browser.key, req.sig, resumeText(challenge, req.grant)))) return no("unknown");
  if (!grants.get(req.grant)) return no("revoked");
  unlockedBy.set(socket, { grant: req.grant, browser: browser.id });
  return { op: "ok" };
}

// ───────────── the socket ─────────────

/** One request per connection (connecting a browser takes two messages); then it stays open while the session lasts. */
function serve(socket: net.Socket) {
  connections.add(socket);
  const challenge = random32();
  const reader = new FrameReader();
  let pairing: { commit: string; nonce: string } | null = null;
  let done = false;
  let patience = setTimeout(() => socket.destroy(), 10_000);
  const send = (r: BridgeReply) => !socket.destroyed && socket.write(frame(r));
  const finish = (r: BridgeReply) => {
    if (r.op === "key" || r.op === "ok") send(r);
    else if (!socket.destroyed) socket.end(frame(r));
  };
  const handle = async (text: string): Promise<BridgeReply | null> => {
    const req = parseBridgeRequest(text);
    if (!req || done) return no("invalid");
    if (req.op === "pair" && !pairing) {
      pairing = { commit: req.commit, nonce: random32() };
      return { op: "nonce", nonce: pairing.nonce };
    }
    done = true;
    clearTimeout(patience);
    if (req.op === "reveal") {
      if (!pairing || commitment(req.key, req.nonce) !== pairing.commit) return no("invalid");
      return connect(req.key, pairingCode(challenge, req.key, req.nonce, pairing.nonce), socket);
    }
    if (pairing) return no("invalid");
    return req.op === "unlock" ? unlock(req, challenge, socket) : req.op === "resume" ? resume(req, challenge, socket) : no("invalid");
  };
  let queue: Promise<void> = Promise.resolve();
  socket.on("data", (d: Buffer) => {
    let texts: string[];
    try {
      texts = reader.push(d);
    } catch {
      socket.destroy();
      return;
    }
    for (const text of texts) {
      queue = queue.then(async () => {
        const r = await handle(text).catch(() => no("invalid"));
        if (r?.op === "nonce") send(r);
        else if (r) finish(r);
      });
    }
  });
  socket.on("error", () => socket.destroy());
  // the browser closed its end: half of a session is none
  socket.on("end", () => socket.destroy());
  socket.on("close", () => {
    clearTimeout(patience);
    connections.delete(socket);
    unlockedBy.delete(socket);
  });
  send({ op: "hello", challenge });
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
  endBrowserSessions();
  const s = server;
  server = null;
  for (const c of connections) c.destroySoon();
  if (s) await new Promise<void>((r) => s.close(() => r()));
  removeSocket();
}

/** on quit: at once (the browsers notice the closed connection) */
export function shutdownBrowserUnlock() {
  endBrowserSessions();
  server?.close();
  server = null;
  removeSocket();
}

// ───────────── the browsers' host manifests ─────────────

const relayPath = () => path.join(path.dirname(browserSocketPath()), app.isPackaged ? "browser-relay" : "browser-relay-dev");
const homeDir = () => (isTestMode() && process.env.OPENPASSWORD_DESKTOP_TEST_BROWSERS_HOME) || os.homedir();

/** The browsers installed here. A development checkout leaves them alone: their manifest is the installed app's. */
function knownPlaces(): BrowserPlace[] {
  if (!app.isPackaged && !(isTestMode() && process.env.OPENPASSWORD_DESKTOP_TEST_BROWSERS_HOME)) return [];
  const home = homeDir();
  return browserPlaces(process.platform)
    .map((p) => ({ ...p, folder: [p.folder, ...(p.otherFolders ?? [])].map((f) => path.join(home, f)).find(existsSync) ?? path.join(home, p.folder), hosts: path.join(home, p.hosts) }))
    .filter((p) => existsSync(p.folder));
}
const addedPlaces = (): BrowserPlace[] => settings().browserFolders.map((folder) => ({ name: path.basename(folder), kind: "chromium", folder, hosts: path.join(folder, "NativeMessagingHosts") }));
const allPlaces = () => [...knownPlaces(), ...addedPlaces()];
const manifestFile = (p: BrowserPlace) => path.join(p.hosts, `${HOST_NAME}.json`);

function writeAtomic(file: string, text: string, mode: number) {
  if (existsSync(file) && readFileSync(file, "utf8") === text && (lstatSync(file).mode & 0o777) === mode) return;
  const tmp = `${file}.${process.pid}.tmp`;
  writeFileSync(tmp, text, { mode });
  chmodSync(tmp, mode);
  renameSync(tmp, file);
}

/** Removes a manifest, if it's one that points to our relay. */
function removeManifest(p: BrowserPlace) {
  const file = manifestFile(p);
  try {
    if ((JSON.parse(readFileSync(file, "utf8")) as { path?: string }).path === relayPath()) rmSync(file);
  } catch {
    /* not there, or not ours */
  }
}

const placeErrors = new Map<string, string>();
/** Writes the relay and the manifests (also at every start: the app may have moved), or removes them. */
function installHosts(on: boolean) {
  placeErrors.clear();
  if (!on) {
    for (const p of allPlaces()) removeManifest(p);
    rmSync(relayPath(), { force: true });
    return;
  }
  writeAtomic(relayPath(), relayScript(process.platform, browserSocketPath(), process.env.APPIMAGE || process.execPath), 0o700);
  for (const p of allPlaces()) {
    const manifest = hostManifest(p.kind, relayPath(), settings().browserExtensionIds);
    try {
      if (!manifest) removeManifest(p);
      else {
        mkdirSync(p.hosts, { recursive: true });
        writeAtomic(manifestFile(p), manifest, 0o600);
      }
    } catch (e) {
      placeErrors.set(p.folder, e instanceof Error ? e.message : String(e));
    }
  }
}

/** where the last "Add Browser…" looked: the panel opens there again */
let lastFolder: string | null = null;

/** "Add Browser…": a Chromium-based browser we don't know, by its profile folder. */
export async function addBrowser(parent: BrowserWindow | null) {
  const o = {
    title: t("Choose the browser's profile folder"),
    message: t("Choose the browser's profile folder: the one with a “Local State” file. The browser shows it at chrome://version under “Profile Path” (one level up)."),
    defaultPath: lastFolder ?? path.join(homeDir(), process.platform === "darwin" ? "Library/Application Support" : ".config"),
    properties: ["openDirectory" as const, "showHiddenFiles" as const],
  };
  const r = parent ? await dialog.showOpenDialog(parent, o) : await dialog.showOpenDialog(o);
  if (r.canceled || !r.filePaths[0]) return;
  lastFolder = path.dirname(r.filePaths[0]);
  addBrowserFolder(r.filePaths[0]);
}

export function addBrowserFolder(chosen: string) {
  // the profile itself ("Default") was chosen: the folder is the one above
  const folder = [chosen, path.dirname(chosen)].find((d) => existsSync(path.join(d, "Local State")));
  if (!folder) throw new Error(t("That isn't a Chromium-based browser's profile folder: it has no “Local State” file."));
  if (!allPlaces().some((p) => p.folder === folder)) patchSettings({ browserFolders: [...settings().browserFolders, folder] });
}

export function removeBrowserFolder(folder: unknown) {
  const p = addedPlaces().find((x) => x.folder === folder);
  if (!p) return;
  removeManifest(p);
  patchSettings({ browserFolders: settings().browserFolders.filter((f) => f !== folder) });
}

export function addExtensionId(id: unknown) {
  const v = typeof id === "string" ? id.trim().replace(/^chrome-extension:\/\//, "").replace(/\/.*$/, "") : "";
  if (!isExtensionId(v)) throw new Error(t("That isn't an extension ID. It has 32 letters, from a to p; the OpenPassword extension shows its own."));
  if (!settings().browserExtensionIds.includes(v)) patchSettings({ browserExtensionIds: [...settings().browserExtensionIds, v] });
}

export const removeExtensionId = (id: unknown) => patchSettings({ browserExtensionIds: settings().browserExtensionIds.filter((x) => x !== id) });

// ───────────── on and off ─────────────

/** one change at a time (off and on again in quick succession) */
let applying: Promise<void> = Promise.resolve();
function apply() {
  applying = applying.then(async () => {
    const on = settings().browserUnlock && browserUnlockSupported();
    try {
      if (on) await start(browserSocketPath());
      else await stop();
      if (browserUnlockSupported()) installHosts(on);
      startError = null;
    } catch (e) {
      startError = e instanceof Error ? e.message : String(e);
    }
    changed();
  });
}

export interface BrowserUnlockStatus {
  supported: boolean;
  enabled: boolean;
  running: boolean;
  error: string | null;
  extensionIds: string[];
  /** where the extension can find the app: found browsers, and folders the person added */
  places: { name: string; folder: string; added: boolean; ready: boolean; error: string | null }[];
  /** browsers the person connected */
  browsers: { id: string; name: string; exe: string; at: number }[];
}

export const browserUnlockStatus = (): BrowserUnlockStatus => {
  const known = browserUnlockSupported() ? knownPlaces() : [];
  return {
    supported: browserUnlockSupported(),
    enabled: settings().browserUnlock,
    running: !!server?.listening,
    error: startError,
    extensionIds: settings().browserExtensionIds,
    places: [...known, ...(browserUnlockSupported() ? addedPlaces() : [])].map((p) => ({ name: p.name, folder: p.folder, added: !known.includes(p), ready: existsSync(manifestFile(p)), error: placeErrors.get(p.folder) ?? null })),
    browsers: connected().map(({ id, name, exe, at }) => ({ id, name, exe, at })),
  };
};

export function initBrowserUnlock() {
  apply();
  type View = Pick<ReturnType<typeof settings>, "browserUnlock" | "browserFolders" | "browserExtensionIds" | "serverUrl">;
  settingsEvents.on("change", (next: View, prev: View) => {
    if (next.serverUrl !== prev.serverUrl) endBrowserSessions();
    if (next.browserUnlock !== prev.browserUnlock || next.browserFolders.join("\n") !== prev.browserFolders.join("\n") || next.browserExtensionIds.join() !== prev.browserExtensionIds.join()) apply();
  });
  pageEvents.on("state", (s: { phase: string; userId: string | null }, prev: { phase: string; userId: string | null }) => {
    if (prev.phase === "unlocked" && (s.phase !== "unlocked" || s.userId !== prev.userId)) endBrowserSessions();
  });
}
