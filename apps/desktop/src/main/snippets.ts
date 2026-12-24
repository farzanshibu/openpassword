import { execFile, spawn, type ChildProcess } from "node:child_process";
import { existsSync } from "node:fs";
import path from "node:path";
import { createInterface } from "node:readline";
import { app, clipboard, dialog, systemPreferences, type BrowserWindow } from "electron";
import { t } from "@openpassword/core/i18n/index";
import { ALWAYS_EXCLUDED, expandSnippet, isBundleId, readHelperLine, readSnippets, type SnippetInfo } from "../shared/snippets.ts";
import { showAppWindow } from "./app-window.ts";
import { fakeSnippetHelper, isTestMode } from "./env.ts";
import { askPage, pageEvents, tellPage, vaultState } from "./page-bridge.ts";
import { patchSettings, settings, settingsEvents } from "./settings.ts";

/**
 * Text snippets (macOS, README → "Text snippets"): a small helper (native/macos/Snippets) watches what's typed for the
 * shortcuts and replaces them. This file decides when it runs: only while the setting is on, the vault is unlocked, a
 * snippet works and macOS allows it; at any other time there is no process that sees a key.
 *
 * The helper is only told the shortcuts. The text of one is asked from the vault page when its shortcut was typed, and
 * passed on without being kept here.
 */
export type SnippetState = "off" | "locked" | "server" | "none" | "permission" | "missing" | "failed" | "starting" | "on";

let child: ChildProcess | null = null;
let state: SnippetState = "off";
let list: SnippetInfo[] = [];
let sent = "";
let failures = 0;
let round = 0;
/** development/test only: how often a helper was started */
let starts = 0;

const helperPath = () => (app.isPackaged ? path.join(process.resourcesPath, "../Helpers/openpassword-snippets") : path.join(app.getAppPath(), "native/macos/build/snippets/openpassword-snippets"));
const supported = () => process.platform === "darwin" || !!fakeSnippetHelper();
const allowed = () => !!fakeSnippetHelper() || (process.platform === "darwin" && systemPreferences.isTrustedAccessibilityClient(false));

function become(next: SnippetState) {
  if (state === next) return;
  state = next;
  settingsEvents.emit("snippets-status");
}

export const snippetStatus = () => ({ supported: supported(), state, list: state === "off" || state === "locked" ? [] : list });
export const snippetHelperForTests = () => ({ running: !!child, starts });

function stop() {
  const c = child;
  child = null;
  sent = "";
  c?.kill();
}

const wanted = () => supported() && settings().snippets && vaultState().phase === "unlocked";

/** Brings the helper in line with the settings, the vault and the permission. */
async function sync() {
  const mine = ++round;
  if (!wanted()) {
    stop();
    list = [];
    return become(settings().snippets && supported() ? "locked" : "off");
  }
  let raw: unknown;
  try {
    raw = await askPage<unknown>({ type: "snippets", shared: settings().snippetsShared });
  } catch {
    raw = null;
  }
  // something changed while the page answered: that change's own round goes on
  if (mine !== round || !wanted()) return;
  const next = readSnippets(raw);
  const changed = JSON.stringify(next) !== JSON.stringify(list);
  list = next;
  if (changed) settingsEvents.emit("snippets-status");
  const shortcuts = [...new Set(list.filter((s) => !s.problem).map((s) => s.shortcut))];
  if (raw === null || !shortcuts.length || !allowed()) {
    stop();
    return become(raw === null ? "server" : !shortcuts.length ? "none" : "permission");
  }
  if (!child && !start()) return;
  const set = JSON.stringify({ op: "set", shortcuts, exclude: [...ALWAYS_EXCLUDED, ...settings().snippetApps.map((a) => a.id)] });
  if (set !== sent) child!.stdin!.write(`${(sent = set)}\n`);
}

function start(): boolean {
  const fake = fakeSnippetHelper();
  // a real one never runs in tests: it would watch the keyboard of whoever runs them
  if (!fake && (isTestMode() || !existsSync(helperPath()))) return become("missing"), false;
  if (failures >= 3) return become("failed"), false; // until it's turned off and on again
  become("starting");
  starts++;
  const c = fake
    ? spawn(process.execPath, [fake], { stdio: ["pipe", "pipe", "ignore"], env: { ...process.env, ELECTRON_RUN_AS_NODE: "1" } })
    : spawn(helperPath(), [], { stdio: ["pipe", "pipe", "ignore"], env: {} });
  child = c;
  c.stdin.on("error", () => {});
  createInterface({ input: c.stdout }).on("line", (line) => {
    if (child !== c) return;
    const m = readHelperLine(line);
    if (m?.op === "ready") {
      failures = 0;
      become("on");
    } else if (m?.op === "denied") {
      // allowed, but it can't listen all the same: don't try for ever
      if (allowed()) return ended();
      stop();
      become("permission");
    } else if (m?.op === "match") void answer(c, m.id, m.shortcut);
  });
  const ended = () => {
    if (child !== c) return;
    // it crashed; the timer starts it again, a few times
    failures++;
    stop();
    become("failed");
  };
  c.on("error", ended);
  c.on("exit", ended);
  return true;
}

async function answer(c: ChildProcess, id: number, shortcut: string) {
  const s = list.find((x) => !x.problem && x.shortcut === shortcut);
  const send = (m: object) => child === c && c.stdin!.write(`${JSON.stringify(m)}\n`);
  try {
    if (!s || !wanted()) throw new Error();
    const r = await askPage<{ text?: unknown; concealed?: unknown } | null>({ type: "snippet-text", itemId: s.itemId, fieldId: s.fieldId, shortcut }, 3000);
    // locked, turned off or edited meanwhile
    if (!r || typeof r.text !== "string" || !wanted()) throw new Error();
    const concealed = r.concealed !== false;
    const now = new Date();
    const locale = app.getSystemLocale() || undefined;
    const text = expandSnippet(r.text, concealed, {
      date: now.toLocaleDateString(locale, { dateStyle: "medium" }),
      time: now.toLocaleTimeString(locale, { timeStyle: "short" }),
      clipboard: !concealed && r.text.includes("{clipboard}") ? await clipboard.readText().catch(() => "") : "",
    });
    if (!text || !wanted()) throw new Error();
    send({ op: "type", id, text });
  } catch {
    send({ op: "cancel", id });
  }
}

export function openSnippetItem(itemId: unknown) {
  if (!list.some((s) => s.itemId === itemId)) return;
  showAppWindow();
  tellPage({ type: "open-item", itemId: itemId as string });
}

let lastFolder = "/Applications";

/** "Add App…": an app where shortcuts are left alone. `chosen`: tests, instead of the panel. */
export async function addSnippetApp(parent: BrowserWindow | null, chosen?: string) {
  let file = chosen;
  if (!file) {
    const o = { title: t("Choose an app"), message: t("Choose an app where shortcuts should stay as they're typed."), defaultPath: lastFolder, filters: [{ name: t("Apps"), extensions: ["app"] }], properties: ["openFile" as const] };
    const r = parent ? await dialog.showOpenDialog(parent, o) : await dialog.showOpenDialog(o);
    if (r.canceled || !r.filePaths[0]) return;
    file = r.filePaths[0];
    lastFolder = path.dirname(file);
  }
  const plist = path.join(file, "Contents/Info.plist");
  const id = await new Promise<string>((resolve) => execFile("/usr/bin/plutil", ["-extract", "CFBundleIdentifier", "raw", "-o", "-", plist], { timeout: 5000 }, (err, out) => resolve(err ? "" : String(out).trim())));
  if (!isBundleId(id)) throw new Error(t("That isn't an app."));
  patchSettings({ snippetApps: [...settings().snippetApps, { id, name: path.basename(file, ".app") }] });
}

export function removeSnippetApp(id: unknown) {
  patchSettings({ snippetApps: settings().snippetApps.filter((a) => a.id !== id) });
}

export function initSnippets() {
  if (!supported()) return;
  pageEvents.on("state", (s: { phase: string; snippets?: string }, prev: { phase: string; snippets?: string }) => {
    if (s.phase !== prev.phase || s.snippets !== prev.snippets) void sync();
  });
  settingsEvents.on("change", (next: ReturnType<typeof settings>, prev: ReturnType<typeof settings>) => {
    if (next.snippets !== prev.snippets) failures = 0;
    if (next.snippets !== prev.snippets || next.snippetsShared !== prev.snippetsShared || next.snippetApps !== prev.snippetApps) void sync();
  });
  // macOS doesn't say when the permission is given (the helper notices when it's taken away)
  setInterval(() => (state === "failed" || state === "server" || (state === "permission" && allowed())) && void sync(), 5000).unref();
  void sync();
}

/** At once when the vault is being locked, not only when the page says it has. */
export function stopSnippets() {
  round++;
  stop();
  if (state !== "off") become("locked");
}
