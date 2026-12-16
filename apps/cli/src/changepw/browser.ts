/**
 * The sandbox a password change runs in: Chrome, Chromium, Edge or Brave as installed, or the Chromium that
 * Playwright installed, started by OpenPassword itself
 *
 * - with the DevTools protocol on a pipe (--remote-debugging-pipe), never a port: no other program, and no AI agent
 *   driving a browser of its own, can attach to it and read what is filled;
 * - with a new, empty profile in a private temporary directory, deleted when the browser closes (unless the person
 *   names a profile to keep): no other sign-ins, cookies or saved data go in, and nothing stays behind;
 * - without extensions (they can read every page), the browser's own password manager, crash reports (they can hold
 *   memory), downloads, permission prompts or page translation.
 *
 * Chromium's own sandbox stays on. It is shown (not headless) so the person can step in for a CAPTCHA or a second
 * factor. `SandboxBrowser` keeps one for a long-lived process (`opw mcp serve`).
 */
import { spawn, type ChildProcess } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import type { Readable, Writable } from "node:stream";
import { Cdp, CdpError } from "../mcp/signin/cdp.ts";

export interface FindOptions {
  env: NodeJS.ProcessEnv;
  platform: NodeJS.Platform;
  home: string;
  exists: (p: string) => boolean;
  /** directory entries, for Playwright's versioned folders */
  list: (dir: string) => string[];
}

const defaults = (): FindOptions => ({
  env: process.env,
  platform: process.platform,
  home: os.homedir(),
  exists: (p) => {
    try {
      return fs.statSync(p).isFile();
    } catch {
      return false;
    }
  },
  list: (dir) => {
    try {
      return fs.readdirSync(dir);
    } catch {
      return [];
    }
  },
});

/** Playwright's browser folder for this platform. */
function playwrightDir(o: FindOptions): string | null {
  const own = o.env.PLAYWRIGHT_BROWSERS_PATH;
  if (own && own !== "0") return own;
  if (o.platform === "darwin") return path.join(o.home, "Library", "Caches", "ms-playwright");
  if (o.platform === "win32") return o.env.LOCALAPPDATA ? path.join(o.env.LOCALAPPDATA, "ms-playwright") : null;
  return path.join(o.env.XDG_CACHE_HOME || path.join(o.home, ".cache"), "ms-playwright");
}

/** Executables to try, most likely first: installed browsers, then Playwright's newest Chromium. */
export function browserCandidates(given: Partial<FindOptions> = {}): string[] {
  const o = { ...defaults(), ...given };
  const out: string[] = [];
  if (o.platform === "darwin") {
    for (const app of ["Google Chrome", "Chromium", "Microsoft Edge", "Brave Browser"]) {
      for (const root of ["/Applications", path.join(o.home, "Applications")]) out.push(path.join(root, `${app}.app`, "Contents", "MacOS", app));
    }
  } else if (o.platform === "win32") {
    for (const base of [o.env.PROGRAMFILES, o.env["PROGRAMFILES(X86)"], o.env.LOCALAPPDATA].filter(Boolean) as string[]) {
      out.push(path.join(base, "Google", "Chrome", "Application", "chrome.exe"), path.join(base, "Chromium", "Application", "chrome.exe"), path.join(base, "Microsoft", "Edge", "Application", "msedge.exe"));
    }
  } else {
    for (const dir of (o.env.PATH ?? "/usr/bin:/usr/local/bin").split(path.delimiter)) {
      for (const name of ["google-chrome", "google-chrome-stable", "chromium", "chromium-browser", "microsoft-edge", "brave-browser"]) out.push(path.join(dir, name));
    }
  }
  const pw = playwrightDir(o);
  if (pw) {
    const versions = o
      .list(pw)
      .filter((d) => /^chromium-\d+$/.test(d))
      .sort((a, b) => Number(b.split("-")[1]) - Number(a.split("-")[1]));
    for (const v of versions) {
      const dir = path.join(pw, v);
      if (o.platform === "darwin") {
        for (const arch of ["chrome-mac-arm64", "chrome-mac-x64", "chrome-mac"]) {
          out.push(path.join(dir, arch, "Google Chrome for Testing.app", "Contents", "MacOS", "Google Chrome for Testing"), path.join(dir, arch, "Chromium.app", "Contents", "MacOS", "Chromium"));
        }
      } else if (o.platform === "win32") out.push(path.join(dir, "chrome-win64", "chrome.exe"), path.join(dir, "chrome-win", "chrome.exe"));
      else out.push(path.join(dir, "chrome-linux64", "chrome"), path.join(dir, "chrome-linux-arm64", "chrome"), path.join(dir, "chrome-linux", "chrome"));
    }
  }
  return out;
}

export function findBrowser(given: Partial<FindOptions> = {}): string | null {
  const o = { ...defaults(), ...given };
  const own = o.env.OPENPASSWORD_BROWSER;
  if (own) return own;
  return browserCandidates(o).find((p) => o.exists(p)) ?? null;
}

/** The arguments a browser is started with. Never --no-sandbox, never a debugging port. */
export function browserArgs(profileDir: string, headless: boolean, platform: NodeJS.Platform = process.platform): string[] {
  return [
    "--remote-debugging-pipe",
    `--user-data-dir=${profileDir}`,
    // the cache inside the profile, so it goes with it
    `--disk-cache-dir=${path.join(profileDir, "Cache")}`,
    "--no-first-run",
    "--no-default-browser-check",
    "--disable-sync",
    // nothing else runs in it: extensions can read every page
    "--disable-extensions",
    "--disable-component-extensions-with-background-pages",
    // a crash report can hold memory, and a password with it
    "--disable-breakpad",
    "--disable-crash-reporter",
    // camera, notifications, clipboard and the like: refused without asking
    "--deny-permission-prompts",
    "--no-pings",
    // the browser's own password manager would offer to save the new password (OpenPassword does that), and page
    // text isn't sent anywhere to be translated
    "--disable-features=PasswordManagerOnboarding,AutofillServerCommunication,Translate,MediaRouter,OptimizationHints",
    ...(platform === "darwin" ? ["--use-mock-keychain"] : []),
    ...(platform === "linux" ? ["--password-store=basic"] : []),
    ...(headless ? ["--headless=new"] : ["--new-window"]),
    "about:blank",
  ];
}

/** Where throwaway profiles go: a private directory of their own under the system's temporary directory. */
export const SANDBOX_PREFIX = "opw-sandbox-";

/**
 * The directory a sandbox's own directory is made in. Chromium on Linux puts a socket at
 * $TMPDIR/org.chromium.Chromium.XXXXXX/SingletonSocket and stops at startup ("Socket path too long") when that path
 * passes the 107 bytes a Unix socket allows, so a long temporary directory is swapped for /tmp there.
 */
export function sandboxBase(tmp: string = os.tmpdir(), platform: NodeJS.Platform = process.platform): string {
  return platform !== "darwin" && platform !== "win32" && tmp.length > 38 ? "/tmp" : tmp;
}

function removeProfile(dir: string) {
  try {
    fs.rmSync(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
  } catch {
    /* gone already, or the OS still holds a file (Windows); it is in the temporary directory either way */
  }
}

/** A new profile: the browser's password manager and its prompts off. */
export function prepareProfile(dir: string) {
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  const prefs = path.join(dir, "Default", "Preferences");
  if (fs.existsSync(prefs)) return;
  fs.mkdirSync(path.dirname(prefs), { recursive: true, mode: 0o700 });
  fs.writeFileSync(prefs, JSON.stringify({ credentials_enable_service: false, profile: { password_manager_enabled: false }, autofill: { profile_enabled: false } }), { mode: 0o600 });
}

export interface LaunchedBrowser {
  cdp: Cdp;
  /** the profile directory; deleted on close unless the person named it */
  profileDir: string;
  /** a throwaway profile, deleted when the browser closes */
  throwaway: boolean;
  /** the browser has exited (closed by OpenPassword, or by the person) */
  readonly exited: boolean;
  close(): Promise<void>;
}

export interface LaunchOptions {
  executable: string;
  /** a profile to keep (--browser-profile); without it, a throwaway one */
  profileDir?: string;
  headless: boolean;
  signal?: AbortSignal;
}

export async function launchBrowser(o: LaunchOptions): Promise<LaunchedBrowser> {
  const throwaway = !o.profileDir;
  // the sandbox's own directory, readable by this user only (mkdtemp: 0700): the throwaway profile, and the browser's
  // temporary files and sockets (its TMPDIR), all deleted when it closes
  let runDir: string;
  try {
    runDir = fs.mkdtempSync(path.join(sandboxBase(), SANDBOX_PREFIX));
  } catch {
    runDir = fs.mkdtempSync(path.join(os.tmpdir(), SANDBOX_PREFIX));
  }
  const profileDir = o.profileDir ?? runDir;
  const cleanUp = () => removeProfile(runDir);
  prepareProfile(profileDir);
  let child: ChildProcess;
  try {
    child = spawn(o.executable, browserArgs(profileDir, o.headless), {
      stdio: ["ignore", "ignore", "pipe", "pipe", "pipe"],
      windowsHide: false,
      env: process.platform === "win32" ? process.env : { ...process.env, TMPDIR: runDir },
    });
  } catch (e) {
    cleanUp();
    throw new CdpError(`Can't start the browser at ${o.executable}: ${(e as Error).message}`);
  }
  let stderr = "";
  child.stderr?.setEncoding("utf8").on("data", (d: string) => (stderr = (stderr + d).slice(-2000)));
  // if this process ends first (Ctrl-C twice, process.exit), the browser and its throwaway profile go with it
  const onExit = () => {
    child.kill("SIGKILL");
    cleanUp();
  };
  process.once("exit", onExit);
  let exited = false;
  const gone = new Promise<void>((r) =>
    child.once("exit", () => {
      exited = true;
      process.off("exit", onExit);
      cleanUp();
      r();
    }),
  );
  await new Promise<void>((resolve, reject) => {
    child.once("error", (e: NodeJS.ErrnoException) => {
      process.off("exit", onExit);
      cleanUp();
      reject(new CdpError(`Can't start the browser at ${o.executable}: ${e.code === "ENOENT" ? "not found" : e.message}`));
    });
    child.once("spawn", () => resolve());
  });
  const cdp = Cdp.overPipe(child.stdio[3] as Writable, child.stdio[4] as Readable);
  const close = async () => {
    if (!exited) {
      await cdp.send("Browser.close", {}, undefined, 5000).catch(() => {});
      cdp.close();
      const t = setTimeout(() => child.kill("SIGKILL"), 5000);
      await gone;
      clearTimeout(t);
    }
    await gone;
  };
  o.signal?.addEventListener("abort", () => void close(), { once: true });
  try {
    await cdp.send("Browser.getVersion", {}, undefined, 30_000);
    // nothing a page offers is saved anywhere
    await cdp.send("Browser.setDownloadBehavior", { behavior: "deny" }, undefined, 5000).catch(() => {});
  } catch {
    await close();
    // Ubuntu 23.10+ blocks the user namespaces Chromium's sandbox needs unless the browser has an AppArmor profile
    // (distribution Chrome/Chromium packages do; Playwright's Chromium doesn't). OpenPassword never turns the sandbox off.
    const why = /SingletonLock|already running|profile appears to be in use/i.test(stderr)
      ? ` The profile ${profileDir} is in use by another browser window: close it, or leave out --browser-profile.`
      : /No usable sandbox/i.test(stderr)
        ? " Its sandbox can't start on this system (Ubuntu 23.10+ restricts unprivileged user namespaces). Install Google Chrome or your distribution's Chromium package, or see https://chromium.googlesource.com/chromium/src/+/main/docs/security/apparmor-userns-restrictions.md."
        : "";
    throw new CdpError(`The browser at ${o.executable} didn't start.${why}`);
  }
  return {
    cdp,
    profileDir,
    throwaway,
    get exited() {
      return exited;
    },
    close,
  };
}

export interface SandboxOptions {
  /** the browser to start, or null when none is installed */
  executable: () => string | null;
  headless: boolean;
  /** after a change that left it open for the person: how long until it closes on its own */
  idleMs?: number;
  launch?: (o: LaunchOptions) => Promise<LaunchedBrowser>;
}

/**
 * One sandbox browser for a long-lived process (`opw mcp serve`): started when a change needs it, closed (and its
 * profile deleted) when a change worked, kept for the person after one that needs them (a CAPTCHA, a code) so that a
 * second try finds what they did, closed after `idleMs` without use, and closed when the process stops.
 */
export class SandboxBrowser {
  private current: Promise<LaunchedBrowser> | null = null;
  private idle: NodeJS.Timeout | null = null;
  private readonly o: SandboxOptions;
  constructor(o: SandboxOptions) {
    this.o = o;
  }

  /** the browser's DevTools connection, starting it if it isn't running */
  async cdp(): Promise<Cdp> {
    this.stopIdle();
    if (this.current) {
      const b = await this.current.catch(() => null);
      if (b && !b.exited && !b.cdp.isClosed) return b.cdp;
      await b?.close();
      this.current = null;
    }
    const executable = this.o.executable();
    if (!executable) throw new CdpError("No Chrome, Chromium, Edge or Brave was found to change passwords in. Install one, or Playwright's Chromium (npx playwright install chromium), or set OPENPASSWORD_BROWSER to its path where the MCP server starts.");
    const launching = (this.o.launch ?? launchBrowser)({ executable, headless: this.o.headless });
    this.current = launching;
    try {
      return (await launching).cdp;
    } catch (e) {
      if (this.current === launching) this.current = null;
      throw e;
    }
  }

  /** after a change: close it now, or keep it for the person a while */
  async release(keepOpen: boolean) {
    if (!keepOpen) return this.close();
    this.stopIdle();
    this.idle = setTimeout(() => void this.close(), this.o.idleMs ?? 15 * 60_000);
    this.idle.unref();
  }

  get running() {
    return this.current !== null;
  }

  async close() {
    this.stopIdle();
    const b = this.current;
    this.current = null;
    await (await b?.catch(() => null))?.close();
  }

  private stopIdle() {
    if (this.idle) clearTimeout(this.idle);
    this.idle = null;
  }
}
