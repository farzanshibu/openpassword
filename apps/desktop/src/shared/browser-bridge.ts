/**
 * "Unlock browsers with OpenPassword": the protocol between the browser extension and the desktop app, and everything
 * about it that doesn't need Electron (unit-tested). The threat model is in README → "Unlocking browsers".
 *
 * The browser starts a relay (relayScript) that joins its native-messaging pipes to the app's socket; the relay is not
 * trusted with anything: what matters is signed by a key that stays in the extension, or encrypted to it.
 *
 *   app       → { op: "hello", challenge }
 * connecting a browser, once:
 *   extension → { op: "pair", commit }          commit = H(key, nonce)
 *   app       → { op: "nonce", nonce }
 *   extension → { op: "reveal", key, nonce }    both sides show H(challenge, key, both nonces) as six digits
 *   app       → { op: "paired", browser }       after the person compared them and approved
 * Neither end can pick its part after seeing the other's, so someone in between can only guess the digits.
 * unlocking:
 *   extension → { op: "unlock", browser, server, userId, eph, sig }
 *   app       → { op: "key", eph, iv, data, grant }   the account key, encrypted to `eph` (ECDH)
 * then the connection stays open, and the app says { op: "lock" } or closes it when the session is over. A browser
 * whose background was restarted asks { op: "resume", browser, grant, sig } whether it still stands.
 * apps/extension/src/shared/desktopbridge.ts is the other end.
 */
import { createHash, randomBytes, webcrypto } from "node:crypto";

export const HOST_NAME = "org.openpassword.desktop";
export const BRIDGE_PROTOCOL = 1;
export const MAX_FRAME = 8192;
/** the add-on id in Firefox's manifest (apps/extension/build.mjs) */
export const FIREFOX_ID = "openpassword@extension.self-hosted";

const { subtle } = webcrypto;
type Key = webcrypto.CryptoKey;

export type BridgeRequest =
  | { op: "pair"; commit: string }
  | { op: "reveal"; key: string; nonce: string }
  | { op: "unlock"; browser: string; server: string; userId: string; eph: string; sig: string }
  | { op: "resume"; browser: string; grant: string; sig: string };

/** why the app said no; the extension turns these into messages */
export type BridgeRefusal = "disabled" | "locked" | "account" | "unidentified" | "changed" | "unknown" | "busy" | "throttled" | "denied" | "unsupported" | "invalid" | "revoked";

export type BridgeReply =
  | { op: "hello"; challenge: string }
  | { op: "nonce"; nonce: string }
  | { op: "paired"; browser: string }
  | { op: "key"; eph: string; iv: string; data: string; grant: string }
  | { op: "ok" }
  | { op: "lock" }
  | { op: "refused"; code: BridgeRefusal };

// ───────────── native messaging frames: a 32-bit length in the computer's byte order, then JSON ─────────────

export function frame(msg: BridgeReply): Buffer {
  const body = Buffer.from(JSON.stringify({ v: BRIDGE_PROTOCOL, ...msg }), "utf8");
  const head = Buffer.alloc(4);
  head.writeUInt32LE(body.length); // macOS and Linux on x64 and arm64 are all little-endian
  return Buffer.concat([head, body]);
}

/** Collects frames from a stream. Throws when one is longer than any request. */
export class FrameReader {
  private buf = Buffer.alloc(0);
  push(chunk: Buffer): string[] {
    this.buf = Buffer.concat([this.buf, chunk]);
    const out: string[] = [];
    while (this.buf.length >= 4) {
      const n = this.buf.readUInt32LE(0);
      if (n > MAX_FRAME) throw new Error("too long");
      if (this.buf.length < 4 + n) break;
      out.push(this.buf.toString("utf8", 4, 4 + n));
      this.buf = this.buf.subarray(4 + n);
    }
    return out;
  }
}

const B64 = /^[A-Za-z0-9_-]+$/;
const ID = /^[\w-]{1,128}$/;
const bytes = (v: unknown, len: number): v is string => typeof v === "string" && B64.test(v) && Buffer.from(v, "base64url").length === len;

export function parseBridgeRequest(text: string): BridgeRequest | null {
  let r: Record<string, unknown>;
  try {
    r = JSON.parse(text) as Record<string, unknown>;
  } catch {
    return null;
  }
  if (!r || typeof r !== "object" || r.v !== BRIDGE_PROTOCOL) return null;
  const id = (v: unknown): v is string => typeof v === "string" && ID.test(v);
  if (r.op === "pair") return bytes(r.commit, 32) ? { op: "pair", commit: r.commit } : null;
  if (r.op === "reveal") return bytes(r.key, 65) && bytes(r.nonce, 32) ? { op: "reveal", key: r.key, nonce: r.nonce } : null;
  if (r.op === "resume") return id(r.browser) && id(r.grant) && bytes(r.sig, 64) ? { op: "resume", browser: r.browser, grant: r.grant, sig: r.sig } : null;
  if (r.op === "unlock") {
    const server = typeof r.server === "string" && r.server.length > 0 && r.server.length <= 2048 && !/[\u0000-\u001f\u007f]/.test(r.server);
    if (!server || !id(r.browser) || !id(r.userId) || !bytes(r.eph, 65) || !bytes(r.sig, 64)) return null;
    return { op: "unlock", browser: r.browser, server: r.server as string, userId: r.userId, eph: r.eph, sig: r.sig };
  }
  return null;
}

// ───────────── connecting a browser ─────────────

const sha256 = (...parts: string[]) => createHash("sha256").update(parts.join("\n"), "utf8").digest();
export const random32 = () => randomBytes(32).toString("base64url");
export const commitment = (key: string, nonce: string) => sha256("opw-browser-commit v1", key, nonce).toString("base64url");
/** the six digits both sides show */
export function pairingCode(challenge: string, key: string, nonce: string, appNonce: string): string {
  const n = sha256("opw-browser-pair v1", challenge, key, nonce, appNonce).readUInt32BE(0) % 1_000_000;
  const s = String(n).padStart(6, "0");
  return `${s.slice(0, 3)} ${s.slice(3)}`;
}
export const browserId = (key: string) => sha256("opw-browser-id v1", key).toString("base64url").slice(0, 22);

/** A browser the person connected. Nothing secret: the key is the public half. */
export interface ConnectedBrowser {
  id: string;
  key: string;
  /** what the person was shown: the program, and on macOS who signed it */
  name: string;
  exe: string;
  team: string | null;
  at: number;
}

export function readBrowsers(raw: unknown): ConnectedBrowser[] {
  const list = (raw as { browsers?: unknown } | null)?.browsers;
  if (!Array.isArray(list)) return [];
  return list.filter((b): b is ConnectedBrowser => {
    const r = (b ?? {}) as Record<string, unknown>;
    return bytes(r.key, 65) && r.id === browserId(r.key) && typeof r.name === "string" && typeof r.exe === "string" && (r.team === null || typeof r.team === "string") && typeof r.at === "number";
  });
}

/** snaps put the revision in the path: an update isn't another program */
const place = (exe: string) => exe.replace(/^\/snap\/([^/]+)\/[^/]+\//, "/snap/$1/");
/** the macOS app a program belongs to: "/Applications/Firefox.app" (the outermost one) */
export const appBundle = (exe: string): string | null => exe.match(/^(.+?\.app)\/Contents\//)?.[1] ?? null;

/**
 * The program connecting now is the one that was approved: same signer (macOS), else same file.
 *
 * A browser that updated itself while it runs no longer matches the files its signature is checked against, so macOS
 * can't confirm it until it's restarted (`updatedTeam`: who signed the app that's in its place now). It still counts as
 * the approved one when it runs from the very app that was approved, and that app is signed by the same people: another
 * program would have had to change the installed app, which macOS keeps others from doing (App Management).
 */
export const sameProgram = (was: Pick<ConnectedBrowser, "exe" | "team">, now: { exe: string; team: string | null; updatedTeam?: string | null }): boolean => {
  if (!was.team) return !now.team && !now.updatedTeam && place(was.exe) === place(now.exe);
  if (now.team) return was.team === now.team;
  return was.team === now.updatedTeam && !!appBundle(was.exe) && appBundle(was.exe) === appBundle(now.exe);
};

/** For `codesign -R`: signed by this Apple team, with a certificate Apple issued (or by the Mac App Store). */
export const teamRequirement = (team: string) => `anchor apple generic and (certificate leaf[subject.OU] = "${team}" or certificate leaf[field.1.2.840.113635.100.6.1.9] exists)`;

// ───────────── signatures and the key ─────────────

export const unlockText = (challenge: string, r: { server: string; userId: string; eph: string }) => ["opw-browser-unlock v1", challenge, r.server, r.userId, r.eph].join("\n");
export const resumeText = (challenge: string, grant: string) => ["opw-browser-resume v1", challenge, grant].join("\n");

export async function verified(key: string, sig: string, text: string): Promise<boolean> {
  try {
    const pub = await subtle.importKey("raw", Buffer.from(key, "base64url"), { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
    return await subtle.verify({ name: "ECDSA", hash: "SHA-256" }, pub, Buffer.from(sig, "base64url"), Buffer.from(text, "utf8"));
  } catch {
    return false;
  }
}

/** Encrypts the account key so that only the extension that signed `req` can open it: not the relay, nor who replaced it. */
export async function sealKey(accountKey: Uint8Array, challenge: string, req: { browser: string; server: string; userId: string; eph: string }): Promise<{ eph: string; iv: string; data: string }> {
  const mine = (await subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, false, ["deriveBits"])) as { publicKey: Key; privateKey: Key };
  const theirs = await subtle.importKey("raw", Buffer.from(req.eph, "base64url"), { name: "ECDH", namedCurve: "P-256" }, false, []);
  const shared = await subtle.importKey("raw", await subtle.deriveBits({ name: "ECDH", public: theirs }, mine.privateKey, 256), "HKDF", false, ["deriveKey"]);
  const info = Buffer.from(["opw-browser-key v1", req.browser, req.server, req.userId].join("\n"), "utf8");
  const key = await subtle.deriveKey({ name: "HKDF", hash: "SHA-256", salt: Buffer.from(challenge, "base64url"), info }, shared, { name: "AES-GCM", length: 256 }, false, ["encrypt"]);
  const iv = randomBytes(12);
  const data = await subtle.encrypt({ name: "AES-GCM", iv }, key, accountKey);
  return { eph: Buffer.from(await subtle.exportKey("raw", mine.publicKey)).toString("base64url"), iv: iv.toString("base64url"), data: Buffer.from(data).toString("base64url") };
}

// ───────────── native messaging hosts ─────────────

export interface BrowserPlace {
  name: string;
  kind: "chromium" | "firefox";
  /** the browser's own folder: it's there when the browser is installed */
  folder: string;
  /** where newer versions keep it */
  otherFolders?: string[];
  /** where its host manifests go, from the home folder */
  hosts: string;
}

const MAC = "Library/Application Support";
const chromium = (name: string, folder: string): BrowserPlace => ({ name, kind: "chromium", folder, hosts: `${folder}/NativeMessagingHosts` });
/**
 * Zen, like other Firefox-based browsers, reads Firefox's host manifests: the folder is fixed in Gecko
 * (toolkit/xre/nsXREDirProvider.cpp, XRE_USER_NATIVE_MANIFESTS), also for profiles in the newer ~/.config folders.
 *
 * DuckDuckGo isn't here: it only installs extensions from its own list of password managers, so ours can't run in it
 * (README → "Unlocking browsers").
 */
const PLACES: Record<string, BrowserPlace[]> = {
  darwin: [
    chromium("Google Chrome", `${MAC}/Google/Chrome`),
    chromium("Chromium", `${MAC}/Chromium`),
    chromium("Microsoft Edge", `${MAC}/Microsoft Edge`),
    chromium("Brave", `${MAC}/BraveSoftware/Brave-Browser`),
    chromium("Vivaldi", `${MAC}/Vivaldi`),
    chromium("Arc", `${MAC}/Arc/User Data`),
    chromium("Opera", `${MAC}/com.operasoftware.Opera`),
    { name: "Firefox", kind: "firefox", folder: `${MAC}/Firefox`, hosts: `${MAC}/Mozilla/NativeMessagingHosts` },
    { name: "Zen", kind: "firefox", folder: `${MAC}/zen`, hosts: `${MAC}/Mozilla/NativeMessagingHosts` },
  ],
  linux: [
    chromium("Google Chrome", ".config/google-chrome"),
    chromium("Chromium", ".config/chromium"),
    chromium("Microsoft Edge", ".config/microsoft-edge"),
    chromium("Brave", ".config/BraveSoftware/Brave-Browser"),
    chromium("Vivaldi", ".config/vivaldi"),
    chromium("Opera", ".config/opera"),
    { name: "Firefox", kind: "firefox", folder: ".mozilla/firefox", otherFolders: [".config/mozilla/firefox"], hosts: ".mozilla/native-messaging-hosts" },
    { name: "Zen", kind: "firefox", folder: ".zen", otherFolders: [".config/zen"], hosts: ".mozilla/native-messaging-hosts" },
  ],
};
export const browserPlaces = (platform: string): BrowserPlace[] => PLACES[platform] ?? [];

/** an extension's id in Chromium-based browsers */
export const isExtensionId = (v: unknown): v is string => typeof v === "string" && /^[a-p]{32}$/.test(v);

/** The host manifest: only these extensions may start the relay. Null for a Chromium browser when no id is known. */
export function hostManifest(kind: BrowserPlace["kind"], relay: string, extensionIds: readonly string[]): string | null {
  if (kind === "chromium" && !extensionIds.length) return null;
  const base = { name: HOST_NAME, description: "OpenPassword desktop app", path: relay, type: "stdio" };
  return `${JSON.stringify(kind === "chromium" ? { ...base, allowed_origins: extensionIds.map((id) => `chrome-extension://${id}/`) } : { ...base, allowed_extensions: [FIREFOX_ID] }, null, 2)}\n`;
}

/** The first argument that turns the app's own program into the relay (Linux). */
export const RELAY_FLAG = "--browser-relay";
const sh = (s: string) => `'${s.replace(/'/g, `'\\''`)}'`;

/**
 * The program the browser starts. It only joins the browser's pipes to the socket, so on macOS it's the system's
 * netcat; Linux has none that can be relied on, so there the app's own program does it (browser-relay.ts).
 */
export function relayScript(platform: string, socket: string, app: string): string {
  const run = platform === "darwin" ? `/usr/bin/nc -U ${sh(socket)}` : `${sh(app)} ${RELAY_FLAG} ${sh(socket)}`;
  return `#!/bin/sh\n# Connects this browser's OpenPassword extension to the OpenPassword app. Written by the app.\nexec ${run}\n`;
}
