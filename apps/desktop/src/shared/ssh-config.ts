/** Text for ~/.ssh/config: one host using one key from the agent. Pure (main process and Desktop Settings). */

/** An `ssh_config` Host pattern: a name, address or wildcard — nothing that could add another line or keyword. */
export const isHostPattern = (s: string) => /^[A-Za-z0-9._:*?-]{1,253}$/.test(s);

/** A readable, unique file name for a key's public half (titles can be anything). */
export function publicKeyFileName(title: string, fingerprint: string): string {
  const slug = title.normalize("NFKD").toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, "").slice(0, 40);
  const tag = fingerprint.replace(/^SHA256:/, "").replace(/[^A-Za-z0-9]/g, "").slice(0, 8);
  return `${slug || "key"}-${tag}.pub`;
}

export interface HostConfig {
  host: string;
  /** the public key file (with ~ for the home folder) */
  identityFile: string;
  /** null on Windows, where OpenSSH talks to the agent's pipe by itself */
  socket: string | null;
}

const quote = (p: string) => (/[\s#"]/.test(p) ? `"${p.replaceAll('"', "")}"` : p);

export function hostConfigSnippet(c: HostConfig): string {
  if (!isHostPattern(c.host)) throw new Error("bad host");
  return [`Host ${c.host}`, ...(c.socket ? [`  IdentityAgent ${quote(c.socket)}`] : []), `  IdentityFile ${quote(c.identityFile)}`, "  IdentitiesOnly yes", ""].join("\n");
}
