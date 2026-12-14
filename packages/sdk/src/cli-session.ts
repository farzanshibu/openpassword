/**
 * The CLI's local state (shared with the SDK so scripts can reuse an `opw signin` session): known accounts (config.json), encrypted sessions and encrypted offline copies.
 *
 * Session model (details and trade-offs in README.md):
 *
 *   `opw signin` signs in (SRP + two-factor), then creates a random 256-bit *session secret*. The account's
 *   symmetric key (which opens the private key and, through it, every vault key) and the server session token
 *   are encrypted with that secret (AES-256-GCM) into sessions/<user>.json. The secret itself is never written
 *   to disk: it is printed as `export OPENPASSWORD_SESSION_<shorthand>=…` for `eval`, or (`--keychain`) stored in the
 *   OS keychain. Each command needs both halves — the file and the secret — and the file stops working after
 *   the idle timeout (capped by the account's auto-lock policy) or 12 hours, whichever comes first.
 *
 *   When the session expires, the decryptable part is deleted; what stays is the server token encrypted with
 *   the account symmetric key ("lockedToken"). The next `opw signin` derives the account key from the password
 *   and Secret Key, opens that token and reuses the server session — so there's no new two-factor prompt
 *   until the server session itself ends (30 days, sign-out, or the device being removed in Settings).
 */
import {
  decryptJSON,
  encryptJSON,
  fromB64,
  importAesKey,
  randomBytes,
  toB64Url,
  type AccountInfo,
  type EncBlob,
  type Keyset,
  type OfflineCopy,
  type Policies,
  type UserInfo,
} from "@openpassword/core";
import { configPath, readJson, removeFile, writeJson } from "./fs-util.ts";
import { keychain, keychainAccount } from "./keychain.ts";
import { OpenPasswordError, invalid } from "./errors.ts";

export interface AccountEntry {
  /** short name for --account and the OPENPASSWORD_SESSION_<shorthand> variable */
  shorthand: string;
  server: string;
  email: string;
  userId: string;
  userName: string;
  accountId: string;
  accountName: string;
  /** where the Secret Key is kept: the OS keychain, or this file (mode 0600) when there's no keychain */
  secretKeyStore: "keychain" | "file";
  secretKey?: string;
  /** where the session secret is kept between commands */
  sessionStore: "env" | "keychain";
  /** key derivation parameters and the encrypted keyset (ciphertext, as the server stores it) */
  kdf: { salt: string; iterations: number };
  keyset: Keyset;
  addedAt: number;
  lastSigninAt: number;
  /**
   * credential stamp from the last sign-in (SessionInfo.credentialStamp): sent with the next sign-in so the server can
   * say the Secret Key was replaced (or the account recovered) instead of reporting a wrong password
   */
  credentialStamp?: string;
}

export interface Config {
  version: 1;
  accounts: AccountEntry[];
  /** user id of the account signed in most recently: the default when --account isn't given */
  latest: string | null;
}

const CONFIG_FILE = () => configPath("config.json");

export function loadConfig(): Config {
  const c = readJson<Config>(CONFIG_FILE());
  if (!c || c.version !== 1 || !Array.isArray(c.accounts)) return { version: 1, accounts: [], latest: null };
  return c;
}

export function saveConfig(c: Config) {
  writeJson(CONFIG_FILE(), c);
}

export const accountLabel = (a: AccountEntry) => `${a.email} on ${hostOf(a.server)}`;
export const hostOf = (server: string) => {
  try {
    return new URL(server).host;
  } catch {
    return server;
  }
};

export const sessionEnvVar = (a: Pick<AccountEntry, "shorthand">) => `OPENPASSWORD_SESSION_${a.shorthand}`;

/** The account a command should use: --account / OPENPASSWORD_ACCOUNT, else the only one, else the latest sign-in. */
export function pickAccount(cfg: Config, query: string | undefined): AccountEntry | null {
  const q = query ?? process.env.OPENPASSWORD_ACCOUNT;
  if (q) {
    const ql = q.toLowerCase();
    const hit =
      cfg.accounts.find((a) => a.shorthand === q) ??
      cfg.accounts.find((a) => a.email === ql) ??
      cfg.accounts.find((a) => a.userId === q) ??
      single(cfg.accounts.filter((a) => a.accountName.toLowerCase() === ql), q) ??
      single(cfg.accounts.filter((a) => hostOf(a.server) === ql), q);
    if (!hit) {
      const known = cfg.accounts.map((a) => a.shorthand).join(", ");
      throw new OpenPasswordError("auth", `No account "${q}" on this computer.`, { hint: known ? `Known accounts: ${known}. Add one with "opw signin --setup-code" or "opw account add".` : "Sign in first: eval $(opw signin)", serverCode: "unknown_account" });
    }
    return hit;
  }
  if (cfg.accounts.length <= 1) return cfg.accounts[0] ?? null;
  return cfg.accounts.find((a) => a.userId === cfg.latest) ?? cfg.accounts[0];
}

function single(list: AccountEntry[], q: string): AccountEntry | undefined {
  if (list.length > 1) throw invalid(`"${q}" matches more than one account: ${list.map((a) => a.shorthand).join(", ")}`, "Use the shorthand or email address with --account.");
  return list[0];
}

export function uniqueShorthand(cfg: Config, email: string, userId: string, wanted?: string): string {
  if (wanted) {
    if (!/^[A-Za-z0-9_]{1,40}$/.test(wanted)) throw invalid("A shorthand can only use letters, digits and _ (it becomes part of an environment variable name).");
    const taken = cfg.accounts.find((a) => a.shorthand === wanted && a.userId !== userId);
    if (taken) throw invalid(`The shorthand "${wanted}" is already used for ${accountLabel(taken)}.`);
    return wanted;
  }
  const mine = cfg.accounts.find((a) => a.userId === userId);
  if (mine) return mine.shorthand;
  const base = email.split("@")[0].toLowerCase().replace(/[^a-z0-9]+/g, "_").replace(/^_+|_+$/g, "").slice(0, 24) || "account";
  let s = base;
  for (let n = 2; cfg.accounts.some((a) => a.shorthand === s); n++) s = `${base}${n}`;
  return s;
}

// ───────────────────────────── Secret Key ─────────────────────────────

export function readSecretKey(a: AccountEntry): string | null {
  if (a.secretKeyStore === "file") return a.secretKey ?? null;
  return keychain()?.get(keychainAccount.secretKey(a.userId)) ?? null;
}

/** Keeps the Secret Key in the OS keychain when there is one; otherwise in config.json (0600). */
export function storeSecretKey(a: AccountEntry, secretKey: string) {
  const kc = keychain();
  if (kc) {
    try {
      kc.set(keychainAccount.secretKey(a.userId), secretKey);
      a.secretKeyStore = "keychain";
      delete a.secretKey;
      return;
    } catch {
      /* fall back to the file */
    }
  }
  a.secretKeyStore = "file";
  a.secretKey = secretKey;
}

// ───────────────────────────── sessions ─────────────────────────────

export interface SessionFile {
  v: 1;
  userId: string;
  /** random id, bound into the encryption so a secret only opens the session it was made for */
  id: string;
  createdAt: number;
  lastUsedAt: number;
  idleMs: number;
  maxMs: number;
  store: "env" | "keychain";
  /** AES-GCM(session secret) of SessionPayload; null once the session expired or was ended */
  unlocked: EncBlob | null;
  /** AES-GCM(account symmetric key) of { token }: lets `opw signin` reuse the server session */
  lockedToken: EncBlob | null;
  /** a session without a server token: unlocked from the offline copy while the server was unreachable */
  offline: boolean;
}

export interface SessionPayload {
  /** raw account symmetric key, base64 */
  symKey: string;
  token: string | null;
}

export const DEFAULT_IDLE_MS = 30 * 60_000;
export const MAX_SESSION_MS = 12 * 3_600_000;

const sessionFile = (userId: string) => configPath("sessions", `${safe(userId)}.json`);
const copyFile = (userId: string) => configPath("offline", `${safe(userId)}.json`);
const safe = (id: string) => id.replace(/[^A-Za-z0-9_-]/g, "_");

export const readSession = (userId: string) => readJson<SessionFile>(sessionFile(userId));
export const writeSession = (s: SessionFile) => writeJson(sessionFile(s.userId), s);
export const removeSession = (userId: string) => removeFile(sessionFile(userId));

const sessionAad = (s: Pick<SessionFile, "userId" | "id">) => `opw-cli-session:${s.userId}:${s.id}`;
const tokenAad = (userId: string) => `opw-cli-token:${userId}`;

export function newSessionSecret(): string {
  return toB64Url(randomBytes(32));
}

async function secretKeyOf(secret: string): Promise<CryptoKey> {
  const raw = fromB64(secret.trim());
  if (raw.length !== 32) throw new Error("bad session secret");
  return importAesKey(raw);
}

export async function sealSession(secret: string, s: Pick<SessionFile, "userId" | "id">, p: SessionPayload): Promise<EncBlob> {
  return encryptJSON(await secretKeyOf(secret), p, sessionAad(s));
}

export async function openSession(secret: string, s: SessionFile): Promise<SessionPayload> {
  if (!s.unlocked) throw new Error("locked");
  return decryptJSON<SessionPayload>(await secretKeyOf(secret), s.unlocked, sessionAad(s));
}

export async function sealToken(symKey: CryptoKey, userId: string, token: string): Promise<EncBlob> {
  return encryptJSON(symKey, { token }, tokenAad(userId));
}

export async function openToken(symKey: CryptoKey, userId: string, blob: EncBlob): Promise<string> {
  return (await decryptJSON<{ token: string }>(symKey, blob, tokenAad(userId))).token;
}

/** Why a session can't be used anymore (null: still valid). */
export function sessionExpiry(s: SessionFile, now = Date.now()): "idle" | "max" | null {
  if (now - s.createdAt > s.maxMs) return "max";
  if (now - s.lastUsedAt > s.idleMs) return "idle";
  return null;
}

/** Expires a session: the decryptable part goes, the encrypted server token stays for the next sign-in. */
export function lockSession(s: SessionFile) {
  s.unlocked = null;
  if (s.lockedToken) writeSession(s);
  else removeSession(s.userId);
  if (s.store === "keychain") keychain()?.delete(keychainAccount.session(s.userId));
}

/** The session secret for an account: OPENPASSWORD_SESSION_<shorthand>, else the keychain (signin --keychain). */
export function sessionSecret(a: AccountEntry): { secret: string; source: "env" | "keychain" } | null {
  const env = process.env[sessionEnvVar(a)];
  if (env?.trim()) return { secret: env.trim(), source: "env" };
  if (a.sessionStore === "keychain") {
    const s = keychain()?.get(keychainAccount.session(a.userId));
    if (s) return { secret: s, source: "keychain" };
  }
  return null;
}

// ───────────────────────────── offline copy ─────────────────────────────

export function readCopy(a: Pick<AccountEntry, "userId" | "email">): OfflineCopy | null {
  const c = readJson<OfflineCopy>(copyFile(a.userId));
  if (!c || c.version !== 1 || c.userId !== a.userId || c.email !== a.email || !Array.isArray(c.vaults) || !Array.isArray(c.items)) return null;
  return c;
}

export const writeCopy = (c: OfflineCopy) => writeJson(copyFile(c.userId), c);
export const removeCopy = (userId: string) => removeFile(copyFile(userId));

export interface Profile {
  user: UserInfo;
  account: AccountInfo;
  policies: Policies | null;
}

/** Everything about an account on this computer goes: sessions, offline copy, keychain entries, config. */
export function forgetAccount(cfg: Config, a: AccountEntry) {
  removeSession(a.userId);
  removeCopy(a.userId);
  const kc = keychain();
  if (kc) {
    kc.delete(keychainAccount.session(a.userId));
    if (a.secretKeyStore === "keychain") kc.delete(keychainAccount.secretKey(a.userId));
  }
  cfg.accounts = cfg.accounts.filter((x) => x.userId !== a.userId);
  if (cfg.latest === a.userId) cfg.latest = cfg.accounts[0]?.userId ?? null;
}
