import "server-only";
import crypto from "node:crypto";
import { KDF_ITERATIONS, parseOtp, srpDecoyVerifier, srpServerStart, srpServerVerify, totp, type Keyset, type SessionInfo, type SrpProof, type SrpStart } from "@openpassword/core";
import { credentialChangeSince, credentialStamp, revocationOf, revokedError } from "./credentials";
import { one, run } from "./db";
import { duoRequired } from "./duo";
import { noteRequestUser } from "./log";
import { HttpError, clientIp, logActivity, newId, openSecret, policiesOf, sealSecret, serverSecret, sha256hex, toAccount, toUser, type AccountRow, type UserRow } from "./http";
import { needPublicKey } from "./keys";
import { isPublicKeyJwk } from "@openpassword/core";
import { msg } from "@openpassword/core";

export const SESSION_COOKIE = "opw_session";
const SESSION_DAYS = 30;

// ───────────────────────────── rate limits ─────────────────────────────

let lastCleanup = 0;
const rateKey = (key: string) => crypto.createHmac("sha256", serverSecret()).update("rate:" + key).digest("base64url").slice(0, 32);

function waitText(ms: number): string {
  const min = Math.ceil(ms / 60_000);
  return min <= 1 ? "a minute" : min < 60 ? `${min} minutes` : `${Math.ceil(min / 60)} hour${min > 60 ? "s" : ""}`;
}

/**
 * Fixed-window rate limit: at most `max` calls per `windowMs` for `key` (e.g. per email, IP or user), else 429.
 * Kept in the database, so limits survive restarts and hold across server processes. Keys are stored as HMACs.
 */
export function throttle(key: string, max = 10, windowMs = 60_000) {
  const now = Date.now();
  if (now - lastCleanup > 60_000) {
    lastCleanup = now;
    run("DELETE FROM rate_limits WHERE reset_at <= ?", now);
  }
  // One statement, so concurrent requests (or processes) can't both slip under the limit.
  const r = one<{ hits: number; reset_at: number }>(
    `INSERT INTO rate_limits (key, hits, reset_at) VALUES (?, 1, ?)
     ON CONFLICT(key) DO UPDATE SET
       hits = CASE WHEN rate_limits.reset_at <= ? THEN 1 ELSE rate_limits.hits + 1 END,
       reset_at = CASE WHEN rate_limits.reset_at <= ? THEN excluded.reset_at ELSE rate_limits.reset_at END
     RETURNING hits, reset_at`,
    rateKey(key),
    now + windowMs,
    now,
    now,
  )!;
  if (r.hits > max) {
    const wait = Math.max(1000, r.reset_at - now);
    throw new HttpError(429, "rate_limited", `Too many attempts. Try again in ${waitText(wait)}.`, {
      headers: { "retry-after": String(Math.ceil(wait / 1000)) },
    });
  }
}

// ───────────────────────────── SRP ─────────────────────────────

// Handshakes live in the database (srp_handshakes), so the second request of a sign-in can reach any server process.
// The server's secret ephemeral value is sealed with the server secret; rows are single use and expire.
const HANDSHAKE_TTL = 120_000;
let lastHandshakeCleanup = 0;

interface HandshakeRow {
  user_id: string | null;
  verifier: string;
  eph_secret: string;
  eph_public: string;
  expires_at: number;
}

/** Decoy salt so the handshake doesn't reveal which emails have accounts. */
export function fakeSalt(email: string): string {
  return crypto.createHmac("sha256", serverSecret()).update("salt:" + email).digest().subarray(0, 16).toString("base64");
}

/** `stamp`: the credential stamp the client kept from its last sign-in (see SessionInfo.credentialStamp). */
export async function startSrp(email: string, user: UserRow | undefined, stamp?: unknown): Promise<SrpStart> {
  const real = user && user.srp_verifier && user.auth_method !== "sso";
  const verifier = real ? user.srp_verifier! : await srpDecoyVerifier(serverSecret().toString("hex") + email);
  const hs = await srpServerStart(verifier);
  const handshakeId = crypto.randomBytes(18).toString("base64url");
  const now = Date.now();
  if (now - lastHandshakeCleanup > 60_000) {
    lastHandshakeCleanup = now;
    run("DELETE FROM srp_handshakes WHERE expires_at < ?", now);
  }
  // Decoys (no such account) are stored too, so both kinds of answer take the same work.
  run(
    "INSERT INTO srp_handshakes (id_hash, user_id, verifier, eph_secret, eph_public, expires_at) VALUES (?,?,?,?,?,?)",
    sha256hex(handshakeId),
    real ? user.id : null,
    verifier,
    sealSecret(hs.b),
    hs.B,
    now + HANDSHAKE_TTL,
  );
  return {
    handshakeId,
    salt: real ? user.salt : fakeSalt(email),
    iterations: real ? user.iterations : KDF_ITERATIONS,
    B: hs.B,
    authMethod: user?.auth_method === "sso" ? "sso" : "password",
    ...(real && credentialChangeSince(user, stamp) ? { credentialsChanged: credentialChangeSince(user, stamp)! } : {}),
  };
}

export type SrpResult = { user: UserRow; M2: string } | { user: null; failedUserId: string | null };

/** Verifies a client SRP proof (single use). Returns the user and the server proof M2. */
export async function verifySrp(proof: SrpProof): Promise<SrpResult> {
  const id = String(proof?.handshakeId ?? "");
  // Taken and removed in one statement: of two requests with the same handshake (on any server process) one gets it.
  const h = id
    ? one<HandshakeRow>("DELETE FROM srp_handshakes WHERE id_hash = ? RETURNING user_id, verifier, eph_secret, eph_public, expires_at", sha256hex(id))
    : undefined;
  if (!h) return { user: null, failedUserId: null };
  if (h.expires_at < Date.now() || !h.user_id) return { user: null, failedUserId: null };
  let b: string;
  try {
    b = openSecret(h.eph_secret);
  } catch {
    return { user: null, failedUserId: null }; // sealed with another server secret (see docs/self-hosting.md)
  }
  const r = await srpServerVerify(h.verifier, { b, B: h.eph_public }, String(proof.A), String(proof.M1)).catch(() => null);
  if (!r) return { user: null, failedUserId: h.user_id };
  const user = one<UserRow>("SELECT * FROM users WHERE id = ?", h.user_id);
  // The credentials may have been replaced since the handshake started (password change, rotated service account
  // token): a proof made with the old ones no longer counts.
  if (user && user.srp_verifier !== h.verifier) return { user: null, failedUserId: h.user_id };
  return user ? { user, M2: r.M2 } : { user: null, failedUserId: null };
}

/** Re-authentication for sensitive changes: a fresh SRP proof for the signed-in user. */
export async function requireProof(user: UserRow, proof: SrpProof | undefined) {
  if (!proof) throw new HttpError(400, "proof_required", msg("Enter your account password to continue"));
  throttle(`proof:${user.id}`, 10);
  const r = await verifySrp(proof);
  if (!r.user || r.user.id !== user.id) throw new HttpError(401, "bad_credentials", msg("Your account password is incorrect."));
}

// ───────────────────────────── two-factor ─────────────────────────────

/** Checks a TOTP code (±1 step) and refuses codes at or before the last one used. */
export async function checkTotp(user: UserRow, code: string, secretSealed = user.mfa_secret): Promise<boolean> {
  if (!secretSealed || !/^\d{6}$/.test(code.replace(/\s/g, ""))) return false;
  const params = parseOtp(openSecret(secretSealed));
  if (!params) return false;
  const c = code.replace(/\s/g, "");
  const now = Date.now();
  for (const drift of [-1, 0, 1]) {
    const t = now + drift * params.period * 1000;
    const counter = Math.floor(t / 1000 / params.period);
    if (counter <= user.mfa_last_counter) continue;
    if ((await totp(params, t)).code === c) {
      // Conditional, so of two requests with the same code (on any server process) only one gets it.
      return Number(run("UPDATE users SET mfa_last_counter = ? WHERE id = ? AND mfa_last_counter < ?", counter, user.id, counter).changes) === 1;
    }
  }
  return false;
}

export function useRecoveryCode(user: UserRow, code: string): boolean {
  // The current list (not the one read at the start of the request), replaced only if nobody changed it meanwhile:
  // each code works once, also when two requests (on any server process) bring it together.
  const current = one<{ mfa_recovery: string }>("SELECT mfa_recovery FROM users WHERE id = ?", user.id)?.mfa_recovery ?? user.mfa_recovery;
  const list = JSON.parse(current) as string[];
  const h = sha256hex(code.trim().toUpperCase().replace(/[^A-Z0-9]/g, ""));
  const i = list.indexOf(h);
  if (i < 0) return false;
  list.splice(i, 1);
  return Number(run("UPDATE users SET mfa_recovery = ? WHERE id = ? AND mfa_recovery = ?", JSON.stringify(list), user.id, current).changes) === 1;
}

export function newRecoveryCodes(): { plain: string[]; hashed: string[] } {
  const A = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ";
  const plain = Array.from({ length: 10 }, () => {
    const b = crypto.randomBytes(10);
    const s = Array.from(b, (x) => A[x & 31]).join("");
    return `${s.slice(0, 5)}-${s.slice(5)}`;
  });
  return { plain, hashed: plain.map((p) => sha256hex(p.replace(/-/g, ""))) };
}

export function createMfaChallenge(userId: string, deviceName: string, purpose: "signin" | "passkey" = "signin"): string {
  const token = crypto.randomBytes(24).toString("base64url");
  run("DELETE FROM mfa_challenges WHERE expires_at < ?", Date.now());
  run("INSERT INTO mfa_challenges (token_hash, user_id, device_name, expires_at, purpose) VALUES (?,?,?,?,?)", sha256hex(token), userId, deviceName, Date.now() + 5 * 60_000, purpose);
  return token;
}

// ───────────────────────────── sessions ─────────────────────────────

/** A service account whose token has passed its expiry date. */
export const tokenExpired = (user: Pick<UserRow, "token_expires_at">, now = Date.now()) => !!user.token_expires_at && user.token_expires_at <= now;

export function createSession(req: Request, userId: string, deviceName: string, deviceId: string | null = null): string {
  // Only reached with valid credentials, so saying that the token expired tells nothing to anyone else.
  const who = one<{ account_id: string; token_expires_at: number | null }>("SELECT account_id, token_expires_at FROM users WHERE id = ?", userId);
  if (who && tokenExpired(who)) {
    logActivity(req, who.account_id, userId, "signin.failed", { type: "user", id: userId }, { device: String(deviceName).slice(0, 120), reason: "expired" });
    throw new HttpError(403, "token_expired", msg("This service account token has expired. An owner or administrator can rotate it or change its expiry date."));
  }
  const token = crypto.randomBytes(32).toString("base64url");
  const now = Date.now();
  run(
    "INSERT INTO sessions (id, token_hash, user_id, device_name, device_id, ip, created_at, last_seen_at, expires_at) VALUES (?,?,?,?,?,?,?,?,?)",
    newId(),
    sha256hex(token),
    userId,
    String(deviceName || "Unknown device").slice(0, 120),
    deviceId,
    clientIp(req),
    now,
    now,
    now + SESSION_DAYS * 864e5,
  );
  run("UPDATE users SET last_auth_at = ? WHERE id = ?", now, userId);
  return token;
}

export function sessionCookie(token: string, req: Request): string {
  const secure = new URL(req.url).protocol === "https:" || req.headers.get("x-forwarded-proto") === "https" ? "; Secure" : "";
  // Lax (not Strict) so the cookie survives the redirect back from an SSO identity provider.
  // Mutations are still protected by the custom x-opw-client header check.
  return `${SESSION_COOKIE}=${token}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${SESSION_DAYS * 86400}${secure}`;
}

export const clearCookie = `${SESSION_COOKIE}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0`;

export function tokenFrom(req: Request): string | null {
  const auth = req.headers.get("authorization");
  if (auth?.startsWith("Bearer ")) return auth.slice(7).trim();
  const cookie = req.headers.get("cookie") ?? "";
  const m = cookie.match(new RegExp(`(?:^|;\\s*)${SESSION_COOKIE}=([^;]+)`));
  return m ? m[1] : null;
}

export interface Ctx {
  user: UserRow;
  account: AccountRow;
  sessionId: string;
  deviceId: string | null;
}

export function currentSession(req: Request): Ctx | null {
  const token = tokenFrom(req);
  if (!token) return null;
  const s = one<{ id: string; user_id: string; device_id: string | null; expires_at: number; last_seen_at: number }>(
    "SELECT id, user_id, device_id, expires_at, last_seen_at FROM sessions WHERE token_hash = ?",
    sha256hex(token),
  );
  const now = Date.now();
  if (!s || s.expires_at < now) return null;
  const user = one<UserRow>("SELECT * FROM users WHERE id = ?", s.user_id);
  if (!user || (user.state !== "active" && user.state !== "invited") || tokenExpired(user, now)) return null;
  const account = one<AccountRow>("SELECT * FROM accounts WHERE id = ?", user.account_id);
  if (!account) return null;
  if (now - s.last_seen_at > 60_000) run("UPDATE sessions SET last_seen_at = ?, ip = ? WHERE id = ?", now, clientIp(req), s.id);
  noteRequestUser(user.id);
  return { user, account, sessionId: s.id, deviceId: s.device_id };
}

export const mfaSetupRequired = (user: UserRow, account: AccountRow) =>
  user.kind === "person" && !user.mfa_enabled_at && user.auth_method !== "sso" && policiesOf(account.id).requireTwoFactor && !duoRequired(user);

/**
 * Signed-in user. Members waiting for admin confirmation ("invited") can use their own Personal vault.
 * When the account requires two-factor authentication, only routes marked `mfaExempt` work until it's on.
 */
export function requireUser(req: Request, opts: { active?: boolean; mfaExempt?: boolean; provisioner?: boolean } = {}): Ctx {
  const c = currentSession(req);
  if (!c) {
    // A session ended on purpose (signed out elsewhere, device removed, new Secret Key…): say why.
    const ended = revocationOf(tokenFrom(req));
    if (ended) throw revokedError(ended);
    throw new HttpError(401, "unauthorized", msg("Sign in required"));
  }
  // The SCIM bridge's account can't do anything except where a route says so (docs/scim.md).
  if (isProvisioner(c.user) && !opts.provisioner) throw new HttpError(403, "provisioner", msg("The provisioning bridge account can only run the SCIM bridge."));
  if (opts.active && c.user.state !== "active") throw new HttpError(403, "pending", msg("Your account is waiting for confirmation by an administrator"));
  if (!opts.mfaExempt && mfaSetupRequired(c.user, c.account)) {
    throw new HttpError(403, "mfa_setup_required", msg("Your administrator requires two-factor authentication. Turn it on to continue."));
  }
  return c;
}

export function requireAdmin(req: Request): Ctx {
  const c = requireUser(req, { active: true });
  if (c.user.role !== "owner" && c.user.role !== "admin") throw new HttpError(403, "forbidden", msg("Administrator access required"));
  return c;
}

export const isProvisioner = (user: Pick<UserRow, "role">) => (user.role as string) === "provisioner";

/** Routes the SCIM bridge shares with owners and administrators; they must limit what it can do there. */
export function requireAdminOrProvisioner(req: Request): Ctx & { provisioner: boolean } {
  const c = requireUser(req, { active: true, provisioner: true });
  const provisioner = isProvisioner(c.user);
  if (!provisioner && c.user.role !== "owner" && c.user.role !== "admin") throw new HttpError(403, "forbidden", msg("Administrator access required"));
  return { ...c, provisioner };
}

export function sessionInfo(token: string, user: UserRow, account: AccountRow): SessionInfo {
  return { token, user: toUser(user), account: toAccount(account), keyset: JSON.parse(user.keyset) as Keyset, credentialStamp: credentialStamp(user.id) };
}

const COLORS = ["#4f7cff", "#e5484d", "#30a46c", "#f76b15", "#8e4ec6", "#0091ff", "#d6409f", "#12a594", "#978365", "#e54666"];
export const randomAvatarColor = () => COLORS[crypto.randomInt(COLORS.length)];

export function validateKeyset(k: unknown): Keyset {
  const ks = k as Keyset;
  if (!ks || typeof ks !== "object" || !isPublicKeyJwk(ks.publicKey) || !ks.encPrivateKey?.ct || !ks.encSymKey?.ct) {
    throw new HttpError(400, "invalid", "Invalid keyset");
  }
  return { publicKey: needPublicKey(ks.publicKey), encPrivateKey: ks.encPrivateKey, encSymKey: ks.encSymKey };
}

export function validateSrpSetup(b: { salt?: unknown; iterations?: unknown; verifier?: unknown }) {
  if (typeof b.salt !== "string" || Buffer.from(b.salt, "base64").length !== 16) throw new HttpError(400, "invalid", "Invalid salt");
  if (!Number.isInteger(b.iterations) || (b.iterations as number) < 100_000) throw new HttpError(400, "invalid", "Invalid iterations");
  if (typeof b.verifier !== "string" || !/^[0-9a-f]{64,1100}$/i.test(b.verifier)) throw new HttpError(400, "invalid", "Invalid verifier");
}

export function normalizeEmail(e: unknown): string {
  const s = String(e ?? "").trim().toLowerCase();
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(s) || s.length > 254) throw new HttpError(400, "invalid_email", msg("Enter a valid email address"));
  return s;
}

export function deviceLabel(req: Request, given?: string): string {
  if (given) return given.slice(0, 120);
  const ua = req.headers.get("user-agent") ?? "";
  const browser = /Edg\//.test(ua) ? "Edge" : /Firefox\//.test(ua) ? "Firefox" : /Chrome\//.test(ua) ? "Chrome" : /Safari\//.test(ua) ? "Safari" : "Browser";
  const os = /iPhone|iPad/.test(ua) ? "iOS" : /Mac OS X/.test(ua) ? "macOS" : /Windows/.test(ua) ? "Windows" : /Android/.test(ua) ? "Android" : /Linux/.test(ua) ? "Linux" : "Unknown OS";
  return `${browser} on ${os}`;
}
