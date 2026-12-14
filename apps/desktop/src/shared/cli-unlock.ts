/**
 * "Unlock opw with OpenPassword": the protocol between the CLI and the desktop app, and the rules that don't need
 * Electron (unit-tested). One JSON line each way per connection; see README → "Unlocking opw".
 */
import { randomBytes } from "node:crypto";

export const CLI_PROTOCOL = 1;
export const MAX_REQUEST_BYTES = 4096;

export type CliRequest =
  /** asks the person to approve handing this account's key to the caller */
  | { op: "unlock"; server: string; userId: string; email: string }
  /** the half of a desktop session's key, while the approval still stands (the app hasn't locked) */
  | { op: "grant"; id: string }
  | { op: "revoke"; id: string };

/** why the app said no; the CLI turns these into messages */
export type CliRefusal = "disabled" | "locked" | "account" | "unidentified" | "busy" | "throttled" | "denied" | "unsupported" | "invalid" | "revoked";

export type CliResponse =
  | { v: 1; ok: true; key?: string; grant?: { id: string; secret: string }; secret?: string }
  | { v: 1; ok: false; code: CliRefusal };

const ID = /^[\w-]{1,128}$/;
const str = (v: unknown, max: number) => (typeof v === "string" && v.length > 0 && v.length <= max ? v : null);

export function parseCliRequest(line: string): CliRequest | null {
  if (line.length > MAX_REQUEST_BYTES) return null;
  let r: Record<string, unknown>;
  try {
    r = JSON.parse(line) as Record<string, unknown>;
  } catch {
    return null;
  }
  if (!r || typeof r !== "object" || r.v !== CLI_PROTOCOL) return null;
  if (r.op === "unlock") {
    const server = str(r.server, 2048);
    const userId = str(r.userId, 128);
    const email = str(r.email, 320);
    // the email is shown to the person: no line breaks or other control characters
    if (!server || !userId || !ID.test(userId) || !email || /[\u0000-\u001f\u007f]/.test(email)) return null;
    return { op: "unlock", server, userId, email };
  }
  if (r.op === "grant" || r.op === "revoke") {
    const id = str(r.id, 64);
    return id && ID.test(id) ? { op: r.op, id } : null;
  }
  return null;
}

/**
 * The approvals still standing. They live only in the main process's memory, so quitting ends them; locking and
 * signing out clear them. The CLI's session file can't be opened without its grant's secret.
 */
export class Grants {
  private map = new Map<string, string>();
  private max: number;
  constructor(max = 32) {
    this.max = max;
  }
  create(): { id: string; secret: string } {
    const id = randomBytes(16).toString("base64url");
    const secret = randomBytes(32).toString("base64url");
    this.map.set(id, secret);
    for (const old of [...this.map.keys()].slice(0, Math.max(0, this.map.size - this.max))) this.map.delete(old);
    return { id, secret };
  }
  get(id: string): string | null {
    return this.map.get(id) ?? null;
  }
  revoke(id: string) {
    this.map.delete(id);
  }
  clear() {
    this.map.clear();
  }
  get size() {
    return this.map.size;
  }
}

/** After "Deny", a program can't keep putting the question up: 30 s of quiet, 10 minutes after three in a row. */
export class Throttle {
  private denials = 0;
  private until = 0;
  blocked(now = Date.now()): boolean {
    return now < this.until;
  }
  denied(now = Date.now()) {
    // a denial long after the last one starts over
    if (now - this.until > 10 * 60_000) this.denials = 0;
    this.denials++;
    this.until = now + (this.denials >= 3 ? 10 * 60_000 : 30_000);
  }
  approved() {
    this.denials = 0;
    this.until = 0;
  }
}
