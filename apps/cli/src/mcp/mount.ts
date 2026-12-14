/**
 * Mounts an agent asked for: each is an `opw environment mount` process (a named pipe, so nothing is written to
 * disk) that lives as long as the MCP server does.
 */
import { spawn, type ChildProcess } from "node:child_process";

/** How to start this very CLI again: `node …/opw.mjs` (or the source), or the compiled binary itself. */
export function selfCommand(argv: string[] = process.argv, execPath = process.execPath, execArgv = process.execArgv): string[] {
  const script = argv[1];
  return script && /\.(m?js|ts)$/i.test(script) && !script.startsWith("/$bunfs/") && !/^[A-Za-z]:[\\/]~BUN/.test(script) ? [execPath, ...execArgv, script] : [execPath];
}

export class Mounts {
  private running = new Map<string, ChildProcess>();
  private command: string[];

  constructor(command: string[] = selfCommand()) {
    this.command = command;
  }

  list(): string[] {
    return [...this.running.keys()];
  }

  /** Starts serving `environmentId` at `target`; resolves once the pipe is there. */
  mount(environmentId: string, target: string, globalArgs: string[], signal: AbortSignal): Promise<void> {
    if (this.running.has(target)) return Promise.reject(new Error(`Something is already mounted at ${target}.`));
    const [cmd, ...pre] = this.command;
    // the id and path are positionals after "--", so neither can be read as a flag
    const child = spawn(cmd, [...pre, "environment", "mount", "--quiet", ...globalArgs, "--", environmentId, target], { stdio: ["ignore", "pipe", "pipe"], windowsHide: true });
    this.running.set(target, child);
    return new Promise((resolve, reject) => {
      let stderr = "";
      let ready = false;
      const stop = () => child.kill("SIGTERM");
      const timer = setTimeout(stop, 60_000);
      signal.addEventListener("abort", stop, { once: true });
      const done = () => {
        clearTimeout(timer);
        signal.removeEventListener("abort", stop);
      };
      child.stderr!.setEncoding("utf8").on("data", (d: string) => (stderr = (stderr + d).slice(-4000)));
      // the path is printed once the pipe exists
      child.stdout!.on("data", () => {
        ready = true;
        done();
        resolve();
      });
      child.on("error", (e) => {
        done();
        this.running.delete(target);
        reject(e);
      });
      child.on("close", () => {
        done();
        if (this.running.get(target) === child) this.running.delete(target);
        if (!ready) reject(new Error(stderr.replace(/^\[ERROR\]\s*/gm, "").trim() || "The mount stopped before it was ready."));
      });
    });
  }

  async unmount(target: string): Promise<boolean> {
    const child = this.running.get(target);
    if (!child) return false;
    const closed = new Promise<void>((r) => child.once("close", () => r()));
    child.kill("SIGTERM");
    await closed;
    return true;
  }

  async unmountAll(): Promise<void> {
    await Promise.all(this.list().map((t) => this.unmount(t)));
  }
}
