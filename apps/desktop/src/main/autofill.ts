import { execFile } from "node:child_process";
import { existsSync, mkdirSync, readFileSync, readdirSync, renameSync, rmSync, statSync, watch, writeFileSync, type FSWatcher } from "node:fs";
import os from "node:os";
import path from "node:path";
import { app, shell } from "electron";
import { AUTOFILL_FILE, AUTOFILL_PENDING_DIR, validAutofillFile, validPendingFile, type AutofillFile, type AutofillHeader, type PendingFile } from "../shared/autofill.ts";
import { isTestMode } from "./env.ts";
import { appFile } from "./paths.ts";
import { t } from "@openpassword/core/i18n/index";

/**
 * macOS AutoFill (the credential provider extension in native/macos): the main process only moves ciphertext
 * between the vault page and the App Group container the extension reads. See src/shared/autofill.ts.
 */

export const APPEX_NAME = "OpenPassword AutoFill.appex";
export const APPEX_BUNDLE_ID = "org.openpassword.desktop.autofill";
const DEFAULT_GROUP = "group.org.openpassword.autofill";

export interface AutofillStatus {
  supported: boolean;
  reason?: string;
  /** the extension is inside this app */
  extensionPresent: boolean;
  /** enabled in System Settings → General → AutoFill & Passwords (null: unknown) */
  enabledInSystem: boolean | null;
  /** an index for this account is in the shared container */
  hasIndex: boolean;
}

function run(cmd: string, args: string[]): Promise<string> {
  return new Promise((resolve) => execFile(cmd, args, { timeout: 3000, encoding: "utf8" }, (err, out) => resolve(err ? "" : String(out))));
}

/** The extension bundle: inside the installed app, or the Xcode build output in a development checkout. */
export function appexPath(): string | null {
  const candidates = app.isPackaged
    ? [path.join(path.dirname(app.getPath("exe")), "..", "PlugIns", APPEX_NAME)]
    : [appFile("native", "macos", "build", "Build", "Products", "Release", APPEX_NAME)];
  return candidates.find((p) => existsSync(p)) ?? null;
}

let groupId: string | null = null;

/** The App Group the extension was built with (Info.plist key OpenPasswordAppGroup), so both sides agree. */
function appGroup(): string {
  if (groupId) return groupId;
  const appex = appexPath();
  if (appex) {
    try {
      const plist = readFileSync(path.join(appex, "Contents", "Info.plist"), "utf8");
      const m = plist.match(/<key>OpenPasswordAppGroup<\/key>\s*<string>([^<]+)<\/string>/);
      if (m && /^[\w.-]+$/.test(m[1])) return (groupId = m[1]);
    } catch {
      /* binary plist or unreadable: use the default */
    }
  }
  return (groupId = DEFAULT_GROUP);
}

export function autofillDir(): string | null {
  if (process.platform !== "darwin") return null;
  if (isTestMode() && process.env.OPENPASSWORD_DESKTOP_TEST_AUTOFILL_DIR) return process.env.OPENPASSWORD_DESKTOP_TEST_AUTOFILL_DIR;
  return path.join(os.homedir(), "Library", "Group Containers", appGroup());
}

const macMajor = () => Number(os.release().split(".")[0]) - 9; // Darwin 23 = macOS 14

export async function autofillStatus(server: string | null, userId: unknown): Promise<AutofillStatus> {
  const extensionPresent = !!appexPath();
  const dir = autofillDir();
  const base = { extensionPresent, enabledInSystem: null, hasIndex: false };
  if (process.platform !== "darwin" || !dir) return { ...base, supported: false, reason: t("AutoFill in other apps is available on Macs.") };
  if (macMajor() < 14) return { ...base, supported: false, reason: t("AutoFill in other apps needs macOS 14 or later.") };
  const f = readIndexFile();
  const hasIndex = !!f && f.server === server && f.userId === userId;
  let enabledInSystem: boolean | null = null;
  if (extensionPresent) {
    const out = (await run("/usr/bin/pluginkit", ["-m", "-A", "-i", APPEX_BUNDLE_ID])).trim();
    enabledInSystem = out.startsWith("+") ? true : out ? false : null;
  }
  return { supported: true, extensionPresent, enabledInSystem, hasIndex };
}

function readIndexFile(): AutofillFile | null {
  const dir = autofillDir();
  if (!dir) return null;
  try {
    const f = JSON.parse(readFileSync(path.join(dir, AUTOFILL_FILE), "utf8"));
    return validAutofillFile(f) ? f : null;
  } catch {
    return null;
  }
}

/** The header of the shared file for this account (no index), so the page can recover its autofill key. */
export function readAutofillHeader(server: string | null, userId: unknown): (AutofillHeader & { updatedAt: number }) | null {
  const f = readIndexFile();
  if (!f || f.server !== server || f.userId !== userId) return null;
  const { index: _index, ...header } = f;
  void _index;
  return header;
}

export function writeAutofillFile(server: string | null, file: unknown) {
  const dir = autofillDir();
  if (!dir) throw new Error(t("AutoFill isn't available on this computer."));
  if (!validAutofillFile(file) || file.server !== server) throw new Error("Invalid AutoFill data");
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  const target = path.join(dir, AUTOFILL_FILE);
  const tmp = `${target}.${process.pid}.tmp`;
  writeFileSync(tmp, JSON.stringify(file), { mode: 0o600 });
  renameSync(tmp, target);
  startWatch();
}

/** Removes the shared file (and anything the extension queued) — sign-out, turning AutoFill off. */
export function clearAutofill(server: string | null, userId?: unknown) {
  const dir = autofillDir();
  if (!dir) return;
  const f = readIndexFile();
  if (userId !== undefined && f && (f.userId !== userId || f.server !== server)) return; // another account's file
  rmSync(path.join(dir, AUTOFILL_FILE), { force: true });
  const pending = path.join(dir, AUTOFILL_PENDING_DIR);
  if (existsSync(pending)) for (const n of readdirSync(pending)) if (/^[A-Za-z0-9-]{1,64}\.json$/.test(n)) rmSync(path.join(pending, n), { force: true });
}

export function listPending(): PendingFile[] {
  const dir = autofillDir();
  if (!dir) return [];
  const pdir = path.join(dir, AUTOFILL_PENDING_DIR);
  if (!existsSync(pdir)) return [];
  const out: PendingFile[] = [];
  for (const n of readdirSync(pdir).filter((x) => /^[A-Za-z0-9-]{1,64}\.json$/.test(x)).slice(0, 50)) {
    try {
      const p = path.join(pdir, n);
      if (statSync(p).size > 512 * 1024) continue;
      const f = JSON.parse(readFileSync(p, "utf8"));
      if (validPendingFile(f) && `${f.id}.json` === n) out.push(f);
    } catch {
      /* partially written: next time */
    }
  }
  return out.sort((a, b) => a.createdAt - b.createdAt);
}

export function ackPending(ids: unknown) {
  const dir = autofillDir();
  if (!dir || !Array.isArray(ids)) return;
  for (const id of ids) if (typeof id === "string" && /^[A-Za-z0-9-]{1,64}$/.test(id)) rmSync(path.join(dir, AUTOFILL_PENDING_DIR, `${id}.json`), { force: true });
}

let watcher: FSWatcher | null = null;
let onPending: (() => void) | null = null;

/**
 * Calls `handler` when the extension queues something (debounced). Watching starts once AutoFill is in use
 * (an index exists or is written), so the app doesn't touch the group container otherwise.
 */
export function watchPending(handler: () => void) {
  onPending = handler;
  const dir = autofillDir();
  if (dir && existsSync(path.join(dir, AUTOFILL_FILE))) startWatch();
}

function startWatch() {
  const dir = autofillDir();
  if (!dir || watcher || !onPending) return;
  const pdir = path.join(dir, AUTOFILL_PENDING_DIR);
  try {
    mkdirSync(pdir, { recursive: true, mode: 0o700 });
    let t: ReturnType<typeof setTimeout> | null = null;
    watcher = watch(pdir, () => {
      if (t) clearTimeout(t);
      t = setTimeout(() => onPending?.(), 300);
    });
    watcher.on("error", () => {
      watcher?.close();
      watcher = null;
    });
  } catch {
    /* the container isn't writable (e.g. App Group protection): the page also checks on every unlock */
  }
}

export function openAutofillSettings() {
  if (process.platform !== "darwin") return;
  void shell.openExternal("x-apple.systempreferences:com.apple.Passwords-Settings.extension");
}
