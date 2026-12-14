/** Linux: who is on the other end of a unix socket, from `ss -xpn` (no Electron here: unit-tested). */

/**
 * Each connection is two sockets, one line each:
 *   u_str ESTAB 0 0 /run/agent.sock 4033669 * 4033668 users:(("openpassword",pid=10,fd=22))   ← our accepted socket
 *   u_str ESTAB 0 0               * 4033668 * 4033669 users:(("ssh-add",pid=42,fd=3))      ← the client
 * So: find our socket by process and descriptor, then the line whose own inode is our peer's. The path is only on our
 * side. Returns null when the other end isn't visible (another user's process).
 */
export function ssPeerPid(output: string, ourPid: number, ourFd: number): number | null {
  const sockets = output.split("\n").flatMap((line) => {
    const m = line.match(/\s(\d+)\s+\S+\s+(\d+)\s+users:\(\((.*)\)\)\s*$/);
    if (!m) return [];
    const users = [...m[3].matchAll(/pid=(\d+),fd=(\d+)/g)].map((u) => ({ pid: Number(u[1]), fd: Number(u[2]) }));
    return [{ inode: m[1], peer: m[2], users }];
  });
  const ours = sockets.find((s) => s.users.some((u) => u.pid === ourPid && u.fd === ourFd));
  const theirs = ours && sockets.find((s) => s.inode === ours.peer && s.peer === ours.inode);
  return theirs?.users.find((u) => u.pid !== ourPid)?.pid ?? null;
}
