import "server-only";
import crypto from "node:crypto";
import type { CredentialChange, EncBlob, SessionEndReason } from "@openpassword/core";
import { all, one, run, tx } from "./db";
import { HttpError, sha256hex, type UserRow } from "./http";
import { msg } from "@openpassword/core";

// ───────────────────────────── ended sessions ─────────────────────────────

const ENDED: Record<SessionEndReason, string> = {
  signed_out_elsewhere: "You were signed out on this device from another device.",
  device_removed: "This device was removed from your account. Its saved data was deleted. Sign in again to use it.",
  password_changed: "Your account password was changed on another device. Sign in again with the new password.",
  secret_key_changed: "Your Secret Key was replaced on another device. Sign in again with the new Secret Key from your new Emergency Kit.",
  recovered: "Your account was recovered or set up again. Sign in again with your new password and Secret Key.",
  two_factor_reset: "Your two-factor authentication was reset by an administrator. Sign in again.",
};

/**
 * Ends the sessions matching `where` (SQL over `sessions`) and remembers why, until they would have expired, so their
 * devices get a clear `session_revoked` error (with `wipe` when the device should delete what it keeps for the account)
 * instead of a bare 401. Tokens are only ever kept as hashes.
 */
export function endSessions(where: string, params: (string | number | null)[], reason: SessionEndReason, wipe = false): number {
  const rows = all<{ token_hash: string; user_id: string; expires_at: number }>(`SELECT token_hash, user_id, expires_at FROM sessions WHERE ${where}`, ...params);
  const now = Date.now();
  for (const r of rows) {
    run(
      `INSERT INTO session_revocations (token_hash, user_id, reason, wipe, created_at, expires_at) VALUES (?,?,?,?,?,?)
       ON CONFLICT(token_hash) DO UPDATE SET user_id = excluded.user_id, reason = excluded.reason, wipe = excluded.wipe, created_at = excluded.created_at, expires_at = excluded.expires_at`,
      r.token_hash, r.user_id, reason, wipe ? 1 : 0, now, r.expires_at,
    );
  }
  if (rows.length) run(`DELETE FROM sessions WHERE ${where}`, ...params);
  run("DELETE FROM session_revocations WHERE expires_at < ?", now);
  return rows.length;
}

export interface Revocation {
  reason: SessionEndReason;
  wipe: boolean;
}

export function revocationOf(token: string | null): Revocation | null {
  if (!token) return null;
  const r = one<{ reason: SessionEndReason; wipe: number; expires_at: number }>("SELECT reason, wipe, expires_at FROM session_revocations WHERE token_hash = ?", sha256hex(token));
  return r && r.expires_at > Date.now() ? { reason: r.reason, wipe: !!r.wipe } : null;
}

export function forgetRevocation(token: string | null) {
  if (token) run("DELETE FROM session_revocations WHERE token_hash = ?", sha256hex(token));
}

/** 401 `session_revoked` with the reason (and `wipe`) for clients. */
export function revokedError(r: Revocation): HttpError {
  return new HttpError(401, "session_revoked", ENDED[r.reason] ?? msg("Sign in again."), { extra: { reason: r.reason, wipe: r.wipe } });
}

// ───────────────────────────── credential stamps ─────────────────────────────

interface StampEntry {
  /** sha256 of the replaced stamp */
  h: string;
  kind: CredentialChange;
  at: number;
}

const newStamp = () => crypto.randomBytes(18).toString("base64url");

/** The current stamp, created on first use. Clients keep it and send it to srp/start. */
export function credentialStamp(userId: string): string {
  const u = one<{ credential_stamp: string | null }>("SELECT credential_stamp FROM users WHERE id = ?", userId);
  if (u?.credential_stamp) return u.credential_stamp;
  run("UPDATE users SET credential_stamp = ? WHERE id = ? AND credential_stamp IS NULL", newStamp(), userId);
  return one<{ credential_stamp: string }>("SELECT credential_stamp FROM users WHERE id = ?", userId)!.credential_stamp;
}

/** Replaces the stamp after a credential change; the old one is remembered (hashed) with what changed. */
export function rotateCredentialStamp(userId: string, kind: CredentialChange): string {
  const u = one<{ credential_stamp: string | null; credential_history: string }>("SELECT credential_stamp, credential_history FROM users WHERE id = ?", userId)!;
  const history = JSON.parse(u.credential_history || "[]") as StampEntry[];
  if (u.credential_stamp) history.unshift({ h: sha256hex(u.credential_stamp), kind, at: Date.now() });
  const stamp = newStamp();
  run("UPDATE users SET credential_stamp = ?, credential_history = ? WHERE id = ?", stamp, JSON.stringify(history.slice(0, 20)), userId);
  return stamp;
}

/**
 * What changed since `stamp` was current, or null (current, unknown, or not given). A stamp is 144 random bits that
 * only the account's own devices ever saw, so this says nothing to anyone probing emails.
 */
export function credentialChangeSince(user: Pick<UserRow, "credential_stamp" | "credential_history">, stamp: unknown): { kind: CredentialChange; at: number } | null {
  if (typeof stamp !== "string" || !stamp || stamp.length > 64 || stamp === user.credential_stamp) return null;
  const history = JSON.parse(user.credential_history || "[]") as StampEntry[];
  const i = history.findIndex((e) => e.h === sha256hex(stamp));
  if (i < 0) return null;
  const since = history.slice(0, i + 1);
  const kind: CredentialChange = since.some((e) => e.kind === "recovery") ? "recovery" : since.some((e) => e.kind === "secret_key") ? "secret_key" : "password";
  return { kind, at: since[0].at };
}

// ───────────────────────────── replacing credentials ─────────────────────────────

export interface NewCredentials {
  salt: string;
  iterations: number;
  verifier: string;
  encSymKey: EncBlob;
}

const REASON: Record<CredentialChange, SessionEndReason> = { password: "password_changed", secret_key: "secret_key_changed", recovery: "recovered" };

/**
 * New salt + SRP verifier + account key wrapping (password change, new Secret Key, recovery with a recovery code). Ends
 * every other session (with a notice), and rotates the credential stamp. Returns the new stamp.
 */
export function replaceCredentials(user: UserRow, m: NewCredentials, kind: CredentialChange, keepSessionId: string | null): string {
  if (!m.encSymKey?.ct || !m.encSymKey.iv) throw new HttpError(400, "invalid", msg("Invalid request"));
  const keyset = { ...JSON.parse(user.keyset), encSymKey: { iv: String(m.encSymKey.iv), ct: String(m.encSymKey.ct) } };
  return tx(() => {
    run("UPDATE users SET salt = ?, iterations = ?, srp_verifier = ?, keyset = ? WHERE id = ?", m.salt, m.iterations, m.verifier.toLowerCase(), JSON.stringify(keyset), user.id);
    if (keepSessionId) endSessions("user_id = ? AND id != ?", [user.id, keepSessionId], REASON[kind]);
    else endSessions("user_id = ?", [user.id], REASON[kind]);
    return rotateCredentialStamp(user.id, kind);
  });
}
