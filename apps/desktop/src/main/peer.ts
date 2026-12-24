/**
 * Who is on the other end of a unix socket connection (SSH agent, opw unlock). Built from what the system's own tools
 * report (lsof on macOS, ss on Linux): enough to name the program to the person, not to authenticate it — another
 * program of the same user can be anything it likes, so the person's approval is what grants anything.
 */
import { execFile } from "node:child_process";
import { existsSync } from "node:fs";
import { readlink } from "node:fs/promises";
import type net from "node:net";
import { lsofPeerPids, lsofSocketAddress, ssPeerPids } from "../shared/unix-peer.ts";

export function run(cmd: string, args: string[]): Promise<string> {
  return new Promise((resolve) => execFile(cmd, args, { timeout: 3000, encoding: "utf8", maxBuffer: 8 * 1024 * 1024 }, (e, out) => resolve(e ? "" : String(out))));
}

/** Every process holding the other end of this connection; empty when it can't be told (Windows, missing tools). */
export async function peerPids(socket: net.Socket): Promise<number[]> {
  const fd = (socket as unknown as { _handle?: { fd?: number } })._handle?.fd;
  if (typeof fd !== "number" || fd < 0) return [];
  try {
    if (process.platform === "darwin") {
      const address = lsofSocketAddress(await run("/usr/sbin/lsof", ["-a", "-n", "-P", "-U", "-p", String(process.pid), "-F", "fd"]), fd);
      return address ? lsofPeerPids(await run("/usr/sbin/lsof", ["-n", "-P", "-U", "-F", "pn"]), address, process.pid) : [];
    }
    if (process.platform === "linux") return ssPeerPids(await run("ss", ["-xpn"]), process.pid, fd);
  } catch {
    /* fall through */
  }
  return [];
}

/** The program a process runs, and the macOS app it was started from ("Terminal"). */
export async function processChain(pid: number): Promise<{ exe: string; app?: string }> {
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

/** The executable file a process is running, as the kernel has it (not argv[0], which the process chooses); "" unknown. */
export async function executableOf(pid: number): Promise<string> {
  if (process.platform === "linux") {
    const exe = await readlink(`/proc/${pid}/exe`).catch(() => "");
    // the kernel adds this once the file is gone, which is what an update does to a program that's running
    const was = exe.replace(/ \(deleted\)$/, "");
    return was !== exe && !existsSync(exe) ? was : exe;
  }
  if (process.platform === "darwin") {
    // the first text mapping listed is the program itself
    const out = await run("/usr/sbin/lsof", ["-a", "-n", "-P", "-p", String(pid), "-d", "txt", "-F", "n"]);
    return out.split("\n").find((l) => l.startsWith("n/"))?.slice(1) ?? "";
  }
  return "";
}
