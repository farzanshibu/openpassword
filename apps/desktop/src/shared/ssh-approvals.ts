import { SshReader } from "./ssh-keys.ts";
import type { SshApprovalMode } from "./settings.ts";

/**
 * Which approvals of the SSH agent are remembered, and what each one covers (README → "SSH agent" → Approval).
 *
 *   "Once per app"       an approval covers that app and that key
 *   "Once for all apps"  it covers that key for every program running on this computer
 *
 * "Every program on this computer" leaves out requests that can come from another one. A connection through agent
 * forwarding (`ssh -A`) or a relay looks like the program that carries it, while whoever has access to the server at
 * the other end is asking. Those keep the rules of "Once per app", and a program that can't be named is asked about
 * every time, whatever is chosen.
 */

/** Where a connection's requests come from: this computer, or possibly another one through the program connected. */
export type Origin = "local" | "forwarded" | "unsure";

export interface ApprovalClient {
  /** the program and the app it runs in; "unknown" when it can't be told */
  id: string;
  origin: Origin;
}

const HOUR = 3600_000;
const HOURS = { "1h": 1, "4h": 4, "8h": 8 } as const;
export const approvalHours = (mode: SshApprovalMode) => (mode === "app" || mode === "always" ? null : HOURS[mode]);

export class ApprovalMemory {
  #until = new Map<string, number>();
  mode: SshApprovalMode = "app";
  allApps = false;

  /** Approvals given under other terms don't carry over. */
  configure(mode: SshApprovalMode, allApps: boolean) {
    if (mode !== this.mode || allApps !== this.allApps) this.clear();
    this.mode = mode;
    this.allApps = allApps;
  }
  clear() {
    this.#until.clear();
  }
  /** What approving this client covers: nothing afterwards, this app, or every app. */
  scope(client: ApprovalClient): "once" | "app" | "all" {
    if (this.mode === "always" || client.id === "unknown") return "once";
    return this.allApps && client.origin === "local" ? "all" : "app";
  }
  covers(client: ApprovalClient, key: string, now = Date.now()): boolean {
    const scope = this.scope(client);
    if (scope === "once") return false;
    const live = (who: string) => (this.#until.get(`${who}\n${key}`) ?? 0) > now;
    return live(client.id) || (scope === "all" && live("*"));
  }
  remember(client: ApprovalClient, key: string, now = Date.now(), hour = HOUR) {
    const scope = this.scope(client);
    if (scope === "once") return;
    const hours = approvalHours(this.mode);
    // for this program too: it keeps the approval if its next connection can't be told apart from a forwarded one
    for (const who of scope === "all" ? ["*", client.id] : [client.id]) this.#until.set(`${who}\n${key}`, hours ? now + hours * hour : Infinity);
  }
}

/**
 * OpenSSH 8.9 and later say what a connection to the agent is for before using it: `session-bind@openssh.com`, with a
 * flag for connections it forwards from the server. Null for any other message.
 */
export function parseSessionBind(body: Buffer): { forwarding: boolean } | null {
  try {
    const r = new SshReader(body);
    if (r.str() !== "session-bind@openssh.com") return null;
    r.bytes(); // host key
    r.bytes(); // session id
    r.bytes(); // signature
    return { forwarding: r.u8() !== 0 };
  } catch {
    return null;
  }
}

/** Programs that pass on other computers' (or containers') requests, and don't say so. */
const RELAY = /^(sshd.*|plink|putty|pageant|dbclient|socat|nc|ncat|netcat|com\.docker\..*|docker.*|podman.*|gvproxy|vpnkit.*|orbstack.*|limactl|colima|qemu.*|ssh-agent.*|gpg-agent|npiperelay|wsl.*)(\.exe)?$/i;

/** `ssh -V`: does this version say when it forwards? (null: not OpenSSH, or unreadable) */
export function saysForwarding(version: string): boolean | null {
  const m = version.match(/OpenSSH(?:_for_Windows)?_(\d+)\.(\d+)/);
  return m ? Number(m[1]) > 8 || (Number(m[1]) === 8 && Number(m[2]) >= 9) : null;
}

/**
 * `binds`: the session-bind messages of this connection so far. The first is the local ssh's own word; later ones can
 * come from the other end, so one that says "forwarding" stays true. An ssh too old to say it could be forwarding a
 * newer one's messages, so its connections count as unsure whatever they contain.
 */
export function originOfConnection(program: string, binds: { forwarding: boolean }[], bindingVersion: boolean | null): Origin {
  if (binds.some((b) => b.forwarding)) return "forwarded";
  if (/^ssh(\.exe)?$/i.test(program)) return binds.length && bindingVersion ? "local" : "unsure";
  return RELAY.test(program) ? "unsure" : "local";
}
