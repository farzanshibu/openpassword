/**
 * Signing in with the desktop app's approval ("Unlock opw with OpenPassword", off by default; macOS and Linux).
 * The app, while unlocked, asks the person and hands over the account key for an account this computer already knows.
 * The session made with it is sealed with the session secret *and* a second secret the app keeps in memory, so it
 * stops opening when the app locks, signs out or quits. Threat model: apps/desktop/README.md → "Unlocking opw".
 *
 * Nothing secret is sent to the socket, and what comes back is checked against the account's keyset.
 */
import { hkdfSync } from "node:crypto";
import { lstatSync } from "node:fs";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { authError } from "./errors.ts";
import { openSession, type SessionFile, type SessionPayload } from "./store.ts";

/** A session made with the desktop app's approval: which approval its second secret belongs to. */
export type DesktopSessionFile = SessionFile & { desktop?: { grant: string } };

export const desktopSocketPath = () => process.env.OPENPASSWORD_DESKTOP_SOCKET || path.join(os.homedir(), ".openpassword", "desktop.sock");

/** The socket exists and only this user could have put it there. OPENPASSWORD_DESKTOP=0 turns the integration off. */
export function desktopAvailable(): boolean {
  if (process.platform === "win32" || /^(0|false|no|off)$/i.test(process.env.OPENPASSWORD_DESKTOP ?? "")) return false;
  try {
    const file = desktopSocketPath();
    const uid = process.getuid!();
    const socket = lstatSync(file);
    const dir = lstatSync(path.dirname(file));
    return socket.isSocket() && socket.uid === uid && !(socket.mode & 0o077) && dir.isDirectory() && dir.uid === uid && !(dir.mode & 0o022);
  } catch {
    return false;
  }
}

interface Reply {
  ok: boolean;
  code?: string;
  key?: string;
  grant?: { id: string; secret: string };
  secret?: string;
}

/** One JSON line each way; null when the app can't be reached or says something else. */
function ask(request: Record<string, unknown>, timeoutMs: number): Promise<Reply | null> {
  return new Promise((resolve) => {
    if (!desktopAvailable()) return resolve(null);
    const socket = net.connect(desktopSocketPath());
    let buf = "";
    const done = (r: Reply | null) => {
      clearTimeout(timer);
      socket.destroy();
      resolve(r);
    };
    const timer = setTimeout(() => done(null), timeoutMs);
    socket.setEncoding("utf8");
    socket.on("connect", () => socket.write(`${JSON.stringify({ v: 1, ...request })}\n`));
    socket.on("data", (d: string) => {
      buf += d;
      if (buf.length > 4096) return done(null);
      const end = buf.indexOf("\n");
      if (end < 0) return;
      try {
        const r = JSON.parse(buf.slice(0, end)) as Reply & { v?: number };
        done(r?.v === 1 && typeof r.ok === "boolean" ? r : null);
      } catch {
        done(null);
      }
    });
    socket.on("error", () => done(null));
    socket.on("close", () => done(null));
  });
}

const REFUSED: Record<string, string> = {
  disabled: "Unlocking opw is turned off in the OpenPassword desktop app.",
  locked: "The OpenPassword desktop app is locked.",
  account: "The OpenPassword desktop app is signed in to another account.",
  unidentified: "The OpenPassword desktop app couldn't tell which program was asking, so it refused.",
  busy: "The OpenPassword desktop app is already asking about another request.",
  throttled: "A request was denied a moment ago, so the OpenPassword desktop app isn't asking again yet.",
  denied: "The request was denied in the OpenPassword desktop app.",
  unsupported: "The OpenPassword desktop app can't unlock opw for this account (single sign-on, or the server's web app is too old).",
};

export interface Approval {
  /** the account key, base64 */
  symKey: string;
  grant: { id: string; secret: string };
}

/** Asks the app to approve (the person sees who is asking). `refused` says why not. */
export async function requestDesktopUnlock(account: { server: string; userId: string; email: string }): Promise<Approval | { refused: string }> {
  // the person may take a while to answer
  const r = await ask({ op: "unlock", server: account.server, userId: account.userId, email: account.email }, 120_000);
  if (!r) return { refused: "The OpenPassword desktop app didn't answer." };
  if (!r.ok || !r.key || !r.grant?.id || !r.grant.secret) return { refused: REFUSED[r.code ?? ""] ?? "The OpenPassword desktop app refused." };
  return { symKey: r.key, grant: r.grant };
}

export const revokeDesktopGrant = (id: string) => ask({ op: "revoke", id }, 2000).then(() => {});

/** The secret a desktop session is sealed with: useless without both halves. */
export function desktopSessionSecret(sessionSecret: string, grantSecret: string): string {
  const half = (s: string) => Buffer.from(s.trim(), "base64url");
  return Buffer.from(hkdfSync("sha256", half(sessionSecret), half(grantSecret), "opw-cli-desktop-session", 32)).toString("base64url");
}

export class DesktopSessionEnded extends Error {
  /** true: the app answered that the approval is over; false: it can't be reached right now */
  revoked: boolean;
  constructor(revoked: boolean) {
    super(revoked ? "The OpenPassword desktop app locked, which ended this session." : "This session was approved in the OpenPassword desktop app, which isn't running (or unlocking opw is off).");
    this.revoked = revoked;
  }
}

/** openSession for any session: a desktop one needs the app's half first. */
export async function openAnySession(secret: string, s: DesktopSessionFile): Promise<SessionPayload> {
  if (!s.desktop) return openSession(secret, s);
  const r = await ask({ op: "grant", id: s.desktop.grant }, 3000);
  if (!r?.ok || !r.secret) throw new DesktopSessionEnded(r?.code === "revoked");
  return openSession(desktopSessionSecret(secret, r.secret), s);
}

export const desktopSessionError = (e: DesktopSessionEnded, hint: string) => authError(e.message, hint, "session_expired");
