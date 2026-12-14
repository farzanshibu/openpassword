/**
 * Who is on the other end of a unix socket, from the system's own tools (no Electron here: unit-tested).
 *
 * Linux, `ss -xpn`: each connection is two sockets, one line each:
 *   u_str ESTAB 0 0 /run/agent.sock 4033669 * 4033668 users:(("openpassword",pid=10,fd=22))   ← our accepted socket
 *   u_str ESTAB 0 0               * 4033668 * 4033669 users:(("ssh-add",pid=42,fd=3))      ← the client
 * So: find our socket by process and descriptor, then the line whose own inode is our peer's. The path is only on our
 * side. The other end of a process of another user isn't visible.
 *
 * macOS, `lsof -U -F`: our descriptor has a kernel address (`-F fd`), and the peer's name is `->` that address.
 */

/** Every process holding the other end (a forked process shares its sockets); empty when it can't be seen. */
export function ssPeerPids(output: string, ourPid: number, ourFd: number): number[] {
  const sockets = output.split("\n").flatMap((line) => {
    const m = line.match(/\s(\d+)\s+\S+\s+(\d+)\s+users:\(\((.*)\)\)\s*$/);
    if (!m) return [];
    const users = [...m[3].matchAll(/pid=(\d+),fd=(\d+)/g)].map((u) => ({ pid: Number(u[1]), fd: Number(u[2]) }));
    return [{ inode: m[1], peer: m[2], users }];
  });
  const ours = sockets.find((s) => s.users.some((u) => u.pid === ourPid && u.fd === ourFd));
  const theirs = ours && sockets.find((s) => s.inode === ours.peer && s.peer === ours.inode);
  return [...new Set(theirs?.users.map((u) => u.pid).filter((p) => p !== ourPid) ?? [])];
}

export const ssPeerPid = (output: string, ourPid: number, ourFd: number): number | null => ssPeerPids(output, ourPid, ourFd)[0] ?? null;

/** `ours`: `lsof -a -U -p <our pid> -F fd`; the kernel address of our descriptor, or null. */
export function lsofSocketAddress(ours: string, fd: number): string | null {
  const lines = ours.split("\n");
  const i = lines.indexOf(`f${fd}`);
  return i >= 0 && lines[i + 1]?.startsWith("d") ? lines[i + 1].slice(1) : null;
}

/** `all`: `lsof -U -F pn`; every other process with a socket connected to `address`. */
export function lsofPeerPids(all: string, address: string, ourPid: number): number[] {
  const out = new Set<number>();
  let pid = 0;
  for (const l of all.split("\n")) {
    if (l[0] === "p") pid = Number(l.slice(1));
    else if (l === `n->${address}` && pid !== ourPid) out.add(pid);
  }
  return [...out];
}
