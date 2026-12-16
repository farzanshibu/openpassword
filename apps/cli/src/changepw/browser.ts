/**
 * A browser of its own for `opw item change-password`: Chrome, Chromium, Edge or Brave as installed, or the
 * Chromium that Playwright installed, started with a profile only OpenPassword uses and with the DevTools protocol
 * on a pipe (--remote-debugging-pipe) instead of a port, so no other program on the machine can attach to it and
 * read what is filled. It is shown (not headless) so the person can step in for a CAPTCHA or a second factor.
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
      else out.push(path.join(dir, "chrome-linux64", "chrome"), path.join(dir, "chrome-linux", "chrome"));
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

/** The arguments a browser is started with. */
export function browserArgs(profileDir: string, headless: boolean, platform: NodeJS.Platform = process.platform): string[] {
  return [
    "--remote-debugging-pipe",
    `--user-data-dir=${profileDir}`,
    "--no-first-run",
    "--no-default-browser-check",
    "--disable-sync",
    // the browser's own password manager would offer to save the new password: OpenPassword does that
    "--disable-features=PasswordManagerOnboarding,AutofillServerCommunication",
    ...(platform === "darwin" ? ["--use-mock-keychain"] : []),
    ...(platform === "linux" ? ["--password-store=basic"] : []),
    ...(headless ? ["--headless=new"] : ["--new-window"]),
    "about:blank",
  ];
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
  close(): Promise<void>;
}

export async function launchBrowser(o: { executable: string; profileDir: string; headless: boolean; signal: AbortSignal }): Promise<LaunchedBrowser> {
  prepareProfile(o.profileDir);
  let child: ChildProcess;
  try {
    child = spawn(o.executable, browserArgs(o.profileDir, o.headless), { stdio: ["ignore", "ignore", "pipe", "pipe", "pipe"], windowsHide: false });
  } catch (e) {
    throw new CdpError(`Can't start the browser at ${o.executable}: ${(e as Error).message}`);
  }
  let stderr = "";
  child.stderr?.setEncoding("utf8").on("data", (d: string) => (stderr = (stderr + d).slice(-2000)));
  const exited = new Promise<void>((r) => child.once("exit", () => r()));
  await new Promise<void>((resolve, reject) => {
    child.once("error", (e: NodeJS.ErrnoException) => reject(new CdpError(`Can't start the browser at ${o.executable}: ${e.code === "ENOENT" ? "not found" : e.message}`)));
    child.once("spawn", () => resolve());
  });
  const cdp = Cdp.overPipe(child.stdio[3] as Writable, child.stdio[4] as Readable);
  const close = async () => {
    if (child.exitCode !== null) return;
    await cdp.send("Browser.close", {}, undefined, 5000).catch(() => {});
    cdp.close();
    const t = setTimeout(() => child.kill("SIGKILL"), 5000);
    await exited;
    clearTimeout(t);
  };
  o.signal.addEventListener("abort", () => void close(), { once: true });
  try {
    await cdp.send("Browser.getVersion", {}, undefined, 30_000);
  } catch {
    await close();
    // Ubuntu 23.10+ blocks the user namespaces Chromium's sandbox needs unless the browser has an AppArmor profile
    // (distribution Chrome/Chromium packages do; Playwright's Chromium doesn't). OpenPassword never turns the sandbox off.
    const why = /SingletonLock|already running|profile appears to be in use/i.test(stderr)
      ? ` The profile ${o.profileDir} is in use by another browser window: close it, or use --browser-profile.`
      : /No usable sandbox/i.test(stderr)
        ? " Its sandbox can't start on this system (Ubuntu 23.10+ restricts unprivileged user namespaces). Install Google Chrome or your distribution's Chromium package, or see https://chromium.googlesource.com/chromium/src/+/main/docs/security/apparmor-userns-restrictions.md."
        : "";
    throw new CdpError(`The browser at ${o.executable} didn't start.${why}`);
  }
  return { cdp, close };
}
