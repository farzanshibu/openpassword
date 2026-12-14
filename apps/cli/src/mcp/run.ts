/**
 * Starts a program for an agent with an environment's variables, and returns its output with the secrets
 * masked. Masking catches accidents, not intent: a program that wants to leak a value can encode or split it,
 * or send it elsewhere. That is why the tool using this is off unless the person starting the server asks for it.
 */
import { spawn } from "node:child_process";
import os from "node:os";
import { Masker } from "../mask.ts";

/** Credentials of opw itself: a program run for an agent must not be able to open the vaults with them. */
export const OWN_SECRETS_RE = /^OPENPASSWORD_(SERVICE_ACCOUNT_TOKEN|SESSION_.*|PASSWORD|MFA_CODE|SETUP_CODE|SECRET_KEY)$/i;

export const MAX_OUTPUT_CHARS = 32_000;

export interface RunResult {
  exitCode: number | null;
  signal: string | null;
  timedOut: boolean;
  stdout: string;
  stderr: string;
  truncated: boolean;
}

/** The forms a secret commonly takes when printed: as is, JSON-escaped, base64 and URL-encoded. */
export function maskVariants(secrets: string[]): string[] {
  const out: string[] = [];
  for (const s of secrets) {
    if (!s) continue;
    out.push(s);
    if (s.length < 6) continue;
    out.push(JSON.stringify(s).slice(1, -1), Buffer.from(s).toString("base64").replace(/=+$/, ""), encodeURIComponent(s));
  }
  return [...new Set(out)];
}

export function childEnv(base: NodeJS.ProcessEnv, vars: Record<string, string>): NodeJS.ProcessEnv {
  const env: NodeJS.ProcessEnv = {};
  for (const [k, v] of Object.entries(base)) if (!OWN_SECRETS_RE.test(k)) env[k] = v;
  return { ...env, ...vars };
}

export function runMasked(o: { command: string[]; cwd?: string; env: NodeJS.ProcessEnv; secrets: string[]; timeoutMs: number; signal: AbortSignal }): Promise<RunResult> {
  const [cmd, ...args] = o.command;
  const windows = process.platform === "win32";
  const variants = maskVariants(o.secrets);
  let truncated = false;
  // nobody watches this output as it arrives, so a possible secret prefix is held until the program ends
  const idle = o.timeoutMs + 60_000;
  const collect = () => {
    let text = "";
    const masker = new Masker(variants, (s) => {
      // keep the end of long output: that's where errors are
      text += s;
      if (text.length > MAX_OUTPUT_CHARS) {
        text = text.slice(-MAX_OUTPUT_CHARS);
        truncated = true;
      }
    }, idle);
    return { masker, text: () => text };
  };
  const out = collect();
  const err = collect();
  return new Promise((resolve, reject) => {
    if (o.signal.aborted) return reject(new Error("Cancelled."));
    const child = spawn(cmd, args, {
      cwd: o.cwd,
      env: o.env,
      // never the server's own stdin: that is the protocol stream
      stdio: ["ignore", "pipe", "pipe"],
      // its own process group, so a timeout stops everything it started
      detached: !windows,
      windowsHide: true,
      shell: windows && !/\.(exe|com)$/i.test(cmd),
    });
    let timedOut = false;
    let failure: NodeJS.ErrnoException | null = null;
    let force: NodeJS.Timeout | undefined;
    const kill = (sig: NodeJS.Signals) => {
      try {
        if (!windows && child.pid) process.kill(-child.pid, sig);
        else child.kill(sig);
      } catch {
        /* already gone */
      }
    };
    const stop = () => {
      kill("SIGTERM");
      force ??= setTimeout(() => {
        kill("SIGKILL");
        child.stdout?.destroy();
        child.stderr?.destroy();
      }, 2000);
    };
    const timer = setTimeout(() => {
      timedOut = true;
      stop();
    }, o.timeoutMs);
    o.signal.addEventListener("abort", stop, { once: true });
    child.stdout.on("data", (c: Buffer) => out.masker.push(c));
    child.stderr.on("data", (c: Buffer) => err.masker.push(c));
    child.on("error", (e: NodeJS.ErrnoException) => (failure = e));
    child.on("close", (code, signal) => {
      clearTimeout(timer);
      if (force) clearTimeout(force);
      o.signal.removeEventListener("abort", stop);
      out.masker.flush();
      err.masker.flush();
      if (failure) return reject(new Error(`Can't run "${cmd}": ${failure.code === "ENOENT" ? "command not found" : failure.message}`));
      resolve({ exitCode: signal ? 128 + (os.constants.signals[signal] ?? 1) : code, signal, timedOut, stdout: out.text(), stderr: err.text(), truncated });
    });
  });
}
