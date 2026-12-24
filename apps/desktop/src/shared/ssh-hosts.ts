/**
 * SSH servers saved in items ("bookmarks"): an ssh_config file with each server's key, and the command line that opens
 * one in a terminal. Pure, unit-tested.
 *
 * Addresses come from items, and items in a shared vault can be edited by others: every address is checked here again
 * against a narrow pattern (core parseSshAddress), nothing is ever put together as shell text, and servers from shared
 * vaults only get into the configuration file one by one, after the person allowed that server with that key.
 */
import { createHash } from "node:crypto";
import { formatSshAddress, isSshAddress, parseSshAddress, type SshAddress } from "@openpassword/core/ssh";
import { t } from "@openpassword/core/i18n/index";
import { blobFromPublicKeyLine, fingerprint } from "./ssh-keys.ts";

export interface SshHost {
  /** the item, address and key; a change to any of them is another host (and has to be allowed again) */
  id: string;
  itemId: string;
  title: string;
  vault: string;
  address: SshAddress;
  /** "ssh-ed25519 AAAA…" of the SSH key it's listed with */
  publicKey: string | null;
  fingerprint: string | null;
  /** in a vault other people can edit */
  shared: boolean;
}

const LIMIT = 500;

/** The vault page's answer to `ssh-hosts`. Entries with an address that isn't an ordinary one are dropped. */
export function sanitizeHosts(raw: unknown): SshHost[] {
  if (!Array.isArray(raw)) return [];
  const out = new Map<string, SshHost>();
  for (const r of raw.slice(0, 5000) as Record<string, unknown>[]) {
    if (!r || typeof r !== "object" || typeof r.itemId !== "string" || typeof r.address !== "string" || r.address.length > 400) continue;
    const address = parseSshAddress(r.address);
    if (!address) continue;
    const blob = typeof r.publicKey === "string" ? blobFromPublicKeyLine(r.publicKey) : null;
    const print = blob && fingerprint(blob);
    const text = (v: unknown) => (typeof v === "string" ? v.replace(/[\p{Cc}\p{Cf}]/gu, " ").slice(0, 200) : "");
    const id = createHash("sha256").update(JSON.stringify([r.itemId, formatSshAddress(address), print ?? ""])).digest("hex").slice(0, 32);
    out.set(id, {
      id,
      itemId: r.itemId,
      title: text(r.title),
      vault: text(r.vault),
      address,
      publicKey: blob ? `${(r.publicKey as string).trim().split(/\s+/)[0]} ${blob.toString("base64")}` : null,
      fingerprint: print,
      shared: r.shared !== false,
    });
    if (out.size >= LIMIT) break;
  }
  return [...out.values()];
}

/** The servers that go into the file: those with a key, from vaults only I can edit or allowed one by one. */
export const configHosts = (hosts: readonly SshHost[], allowed: readonly string[]): SshHost[] => hosts.filter((h) => h.publicKey && (!h.shared || allowed.includes(h.id)));

export const configHeader = "# Written by OpenPassword from the servers of your SSH keys. Changes made here are overwritten.\n";

/** ssh_config: % starts a token, and values with spaces need quotes. Paths ssh_config can't express are refused. */
function pathValue(p: string): string {
  if (/["\p{Cc}]/u.test(p)) throw new Error("bad path");
  const v = p.replaceAll("%", "%%");
  return /[\s#]/.test(v) ? `"${v}"` : v;
}

/**
 * Host blocks offering each server only the keys saved for it. A server saved with different user names gets one block
 * per name, so each uses its own key.
 */
export function buildSshConfig(hosts: readonly (Pick<SshHost, "address"> & { identityFile: string })[], socket: string | null): string {
  const byHost = new Map<string, (typeof hosts)[number][]>();
  for (const h of hosts) {
    if (!isSshAddress(h.address)) throw new Error("bad address"); // checked when it was read; never write anything else
    const key = h.address.host.toLowerCase();
    byHost.set(key, [...(byHost.get(key) ?? []), h]);
  }
  const blocks = [...byHost].sort(([a], [b]) => (a < b ? -1 : 1)).flatMap(([host, list]) => {
    const ports = [...new Set(list.map((h) => h.address.port))];
    const users = [...new Set(list.map((h) => h.address.user))].sort((a, b) => Number(a === null) - Number(b === null) || (a! < b! ? -1 : 1));
    return users.map((user) => {
      const files = [...new Set(list.filter((h) => h.address.user === user).map((h) => h.identityFile))];
      return [
        users.length === 1 ? `Host ${host}` : user === null ? `Match originalhost ${host}` : `Match originalhost ${host} user ${user}`,
        ...(users.length === 1 && user !== null ? [`  User ${user}`] : []),
        ...(ports.length === 1 && ports[0] !== null ? [`  Port ${ports[0]}`] : []),
        ...(socket ? [`  IdentityAgent ${pathValue(socket)}`] : []),
        ...files.map((f) => `  IdentityFile ${pathValue(f)}`),
        "  IdentitiesOnly yes",
        "",
      ].join("\n");
    });
  });
  return [configHeader, ...blocks].join("\n");
}

// ── ~/.ssh/config ──────────────────────────────────────

export const includeLine = (file: string) => `Include ${pathValue(file).replaceAll("%%", "%")}`;

/** Whether an ssh_config already includes the file (given in any of its spellings, e.g. with ~ and in full). */
export function hasInclude(config: string, files: readonly string[]): boolean {
  return config.split(/\r?\n/).some((line) => {
    const m = /^\s*include[\s=]+(.+)$/i.exec(line);
    return !!m && (m[1].match(/"[^"]*"|\S+/g) ?? []).some((w) => files.includes(w.replace(/^"|"$/g, "")));
  });
}

/** Above everything else: ssh uses the first value it finds, and a line after a Host block would belong to it. */
export const withInclude = (config: string, file: string) => `# Servers of your SSH keys in OpenPassword\n${includeLine(file)}\n${config ? `\n${config}` : ""}`;

// ── opening one in a terminal ──────────────────────────

export interface CommandPlan {
  command: string;
  args: string[];
}

/** Arguments for ssh, each its own argument. The key's public half and agent when it's known which key it is. */
export function sshArguments(a: SshAddress, key?: { publicKeyFile: string; socket: string | null } | null): string[] {
  if (!isSshAddress(a)) throw new Error(t("That server address can't be used."));
  const quoted = key?.socket && !/["\p{Cc}]/u.test(key.socket) ? [`-oIdentityAgent="${key.socket.replaceAll("%", "%%")}"`] : [];
  return [
    ...(key ? [...quoted, "-oIdentitiesOnly=yes", "-i", key.publicKeyFile] : []),
    ...(a.port ? ["-p", String(a.port)] : []),
    ...(a.user ? ["-l", a.user] : []),
    "--",
    a.host,
  ];
}

export const SSH_PLACEHOLDER = "{ssh}";

/**
 * The person's own terminal command, as words ("quotes" keep spaces together). There's no shell: nothing in it is
 * expanded. `{ssh}` stands for ssh and its arguments, and must be a word of its own; without it they go at the end.
 */
export function parseTerminalCommand(text: string): string[] {
  if (text.length > 1000 || /[\p{Cc}]/u.test(text)) throw new Error(t("That command can't be used."));
  const words: string[] = [];
  const re = /\s*((?:"[^"]*"|'[^']*'|[^\s"'])+)/gy;
  let at = 0;
  for (let m = re.exec(text); m; m = re.exec(text)) {
    words.push(m[1].replace(/"([^"]*)"|'([^']*)'/g, (_x, a?: string, b?: string) => a ?? b ?? ""));
    at = re.lastIndex;
  }
  if (text.slice(at).trim()) throw new Error(t("A quote in the command isn't closed."));
  if (!words.length || !words[0] || words[0].startsWith("-") || words[0] === SSH_PLACEHOLDER) throw new Error(t("Enter the terminal's command, like: wezterm start -- {ssh}", { ssh: SSH_PLACEHOLDER }));
  if (words.some((w) => w !== SSH_PLACEHOLDER && w.includes(SSH_PLACEHOLDER)) || words.filter((w) => w === SSH_PLACEHOLDER).length > 1)
    throw new Error(t("Put {ssh} in the command once, as a word of its own.", { ssh: SSH_PLACEHOLDER }));
  return words;
}

export function customTerminal(command: string, ssh: string[]): CommandPlan {
  const words = parseTerminalCommand(command);
  const at = words.indexOf(SSH_PLACEHOLDER);
  const all = at < 0 ? [...words, ...ssh] : [...words.slice(0, at), ...ssh, ...words.slice(at + 1)];
  return { command: all[0], args: all.slice(1) };
}

/** Terminals on Linux and what they want before the command, in the order they're tried. */
export const LINUX_TERMINALS: readonly (readonly [string, ...string[]])[] = [
  ["x-terminal-emulator", "-e"],
  ["gnome-terminal", "--"],
  ["konsole", "-e"],
  ["xfce4-terminal", "-x"],
  ["kitty"],
  ["alacritty", "-e"],
  ["foot"],
  ["xterm", "-e"],
];

/**
 * macOS: Terminal and iTerm open ssh:// addresses themselves, so there's no command to put together; which key is used
 * then follows from the ssh configuration. Windows: ssh.exe gets a console window of its own.
 */
export function defaultTerminal(platform: NodeJS.Platform, app: "default" | "iterm", a: SshAddress, ssh: string[], installed: (cmd: string) => boolean): CommandPlan | null {
  if (!isSshAddress(a)) throw new Error(t("That server address can't be used."));
  if (platform === "darwin") return { command: "/usr/bin/open", args: ["-b", app === "iterm" ? "com.googlecode.iterm2" : "com.apple.Terminal", formatSshAddress(a)] };
  if (platform === "win32") return { command: ssh[0], args: ssh.slice(1) };
  const found = LINUX_TERMINALS.find(([cmd]) => installed(cmd));
  return found ? { command: found[0], args: [...found.slice(1), ...ssh] } : null;
}
