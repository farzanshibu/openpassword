import "server-only";
import crypto from "node:crypto";
import {
  WEBAUTHN_ALGORITHMS,
  WebAuthnError,
  verifyAuthenticationResponse,
  verifyRegistrationResponse,
  type CreationOptionsJSON,
  type MfaMethods,
  type RegistrationResponseJSON,
  type RequestOptionsJSON,
  type SecondFactor,
  type SecurityKeyInfo,
} from "@openpassword/core";
import { checkTotp, useRecoveryCode as redeemRecoveryCode } from "./auth";
import { all, one, run } from "./db";
import { consumeDuo, duoRequired } from "./duo";
import { HttpError, appUrl, logActivity, newId, sha256hex, type UserRow } from "./http";
import { logger } from "./log";
import { sendMail } from "./mail";
import { msg } from "@openpassword/core";

/**
 * Two-factor authentication: authenticator app (TOTP), security keys (WebAuthn) and single-use two-factor recovery
 * codes. `users.mfa_enabled_at` means "two-factor is on" whichever methods provide it; `mfa_secret` is the app.
 */

export interface WebAuthnCredentialRow {
  id: string;
  user_id: string;
  credential_id: string;
  public_key: string;
  algorithm: number;
  sign_count: number;
  transports: string;
  aaguid: string | null;
  backup_eligible: number;
  name: string;
  created_at: number;
  last_used_at: number | null;
}

export const toSecurityKey = (r: WebAuthnCredentialRow): SecurityKeyInfo => ({
  id: r.id,
  name: r.name,
  createdAt: r.created_at,
  lastUsedAt: r.last_used_at,
  synced: !!r.backup_eligible,
  transports: JSON.parse(r.transports || "[]"),
});

export function securityKeysOf(userId: string): WebAuthnCredentialRow[] {
  return all<WebAuthnCredentialRow>("SELECT * FROM webauthn_credentials WHERE user_id = ? ORDER BY created_at", userId);
}

export function mfaMethods(user: UserRow): MfaMethods {
  const n = one<{ n: number }>("SELECT COUNT(*) n FROM webauthn_credentials WHERE user_id = ?", user.id)!.n;
  return { totp: !!user.mfa_secret && !!user.mfa_enabled_at, securityKeys: n };
}

/** What a sign-in asks for: the person's own methods, or only Duo when the account requires it. */
export function signinMethods(user: UserRow): MfaMethods {
  return duoRequired(user) ? { totp: false, securityKeys: 0, duo: true } : mfaMethods(user);
}

/** Turns two-factor off entirely when no method is left. */
export function settleMfa(userId: string) {
  const u = one<UserRow>("SELECT * FROM users WHERE id = ?", userId)!;
  const m = mfaMethods(u);
  if (!m.totp && !m.securityKeys && u.mfa_enabled_at) run("UPDATE users SET mfa_enabled_at = NULL, mfa_recovery = '[]', mfa_last_counter = 0 WHERE id = ?", userId);
}

/** Everything two-factor, gone (administrator reset, account recovery by an administrator). */
export function resetMfa(userId: string) {
  run("UPDATE users SET mfa_secret = NULL, mfa_pending_secret = NULL, mfa_enabled_at = NULL, mfa_recovery = '[]', mfa_last_counter = 0 WHERE id = ?", userId);
  run("DELETE FROM webauthn_credentials WHERE user_id = ?", userId);
  run("DELETE FROM webauthn_challenges WHERE user_id = ?", userId);
}

// ───────────────────────────── WebAuthn relying party ─────────────────────────────

/** RP ID = this server's host name (PUBLIC_URL when set); the origin must match exactly. */
export function relyingParty(req: Request): { rpId: string; origin: string; name: string } {
  const u = new URL(appUrl(req));
  return { rpId: u.hostname, origin: u.origin, name: "OpenPassword" };
}

const CHALLENGE_TTL = 5 * 60_000;

function newChallenge(key: string, userId: string): string {
  const challenge = crypto.randomBytes(32).toString("base64url");
  run("DELETE FROM webauthn_challenges WHERE expires_at < ?", Date.now());
  run("INSERT INTO webauthn_challenges (key, user_id, challenge, expires_at) VALUES (?,?,?,?) ON CONFLICT(key) DO UPDATE SET user_id = excluded.user_id, challenge = excluded.challenge, expires_at = excluded.expires_at", key, userId, challenge, Date.now() + CHALLENGE_TTL);
  return challenge;
}

/** Single use: the challenge is deleted whether or not the response verifies. */
function takeChallenge(key: string, userId: string): string | null {
  const r = one<{ challenge: string; user_id: string; expires_at: number }>("DELETE FROM webauthn_challenges WHERE key = ? RETURNING challenge, user_id, expires_at", key);
  return r && r.user_id === userId && r.expires_at > Date.now() ? r.challenge : null;
}

const transportsOf = (r: WebAuthnCredentialRow) => JSON.parse(r.transports || "[]") as string[];

export function registrationOptions(req: Request, user: UserRow): CreationOptionsJSON {
  const rp = relyingParty(req);
  const keys = securityKeysOf(user.id);
  if (keys.length >= 10) throw new HttpError(409, "too_many_keys", msg("You can register up to 10 security keys. Remove one first."));
  return {
    challenge: newChallenge(`register:${user.id}`, user.id),
    rp: { id: rp.rpId, name: rp.name },
    // the user handle is an opaque per-user value, never the email (WebAuthn §14.6.1)
    user: { id: crypto.createHmac("sha256", "opw-webauthn-user").update(user.id).digest("base64url").slice(0, 22), name: user.email, displayName: user.name },
    pubKeyCredParams: WEBAUTHN_ALGORITHMS.map((alg) => ({ type: "public-key" as const, alg })),
    timeout: 120_000,
    excludeCredentials: keys.map((k) => ({ type: "public-key" as const, id: k.credential_id, transports: transportsOf(k) })),
    authenticatorSelection: { residentKey: "discouraged", userVerification: "discouraged" },
    attestation: "none",
  };
}

export async function registerSecurityKey(req: Request, user: UserRow, name: unknown, credential: RegistrationResponseJSON): Promise<WebAuthnCredentialRow> {
  const challenge = takeChallenge(`register:${user.id}`, user.id);
  if (!challenge) throw new HttpError(400, "webauthn_expired", msg("That took too long. Try adding the security key again."));
  const rp = relyingParty(req);
  let v;
  try {
    v = await verifyRegistrationResponse(credential, { challenge, origins: [rp.origin], rpId: rp.rpId });
  } catch (e) {
    if (e instanceof WebAuthnError) {
      logger.info("security key registration refused", { check: e.code, userId: user.id });
      throw new HttpError(400, "webauthn_invalid", msg("The security key's response couldn't be verified. Try again."));
    }
    throw e;
  }
  if (one("SELECT 1 FROM webauthn_credentials WHERE credential_id = ?", v.credentialId)) throw new HttpError(409, "exists", msg("This security key is already registered."));
  const row: WebAuthnCredentialRow = {
    id: newId(),
    user_id: user.id,
    credential_id: v.credentialId,
    public_key: v.publicKey,
    algorithm: v.algorithm,
    sign_count: v.signCount,
    transports: JSON.stringify(v.transports),
    aaguid: v.aaguid,
    backup_eligible: v.backupEligible ? 1 : 0,
    name: String(name ?? "").trim().slice(0, 60) || "Security key",
    created_at: Date.now(),
    last_used_at: null,
  };
  run(
    `INSERT INTO webauthn_credentials (id, user_id, credential_id, public_key, algorithm, sign_count, transports, aaguid, backup_eligible, name, created_at)
     VALUES (?,?,?,?,?,?,?,?,?,?,?)`,
    row.id, row.user_id, row.credential_id, row.public_key, row.algorithm, row.sign_count, row.transports, row.aaguid, row.backup_eligible, row.name, row.created_at,
  );
  return row;
}

/** Assertion options for a pending two-factor challenge; `key` identifies the challenge (e.g. the MFA token hash). */
export function assertionOptions(req: Request, user: UserRow, key: string): RequestOptionsJSON {
  const keys = securityKeysOf(user.id);
  if (!keys.length) throw new HttpError(400, "no_security_keys", msg("There are no security keys on this account."));
  return {
    challenge: newChallenge(key, user.id),
    rpId: relyingParty(req).rpId,
    timeout: 120_000,
    allowCredentials: keys.map((k) => ({ type: "public-key" as const, id: k.credential_id, transports: transportsOf(k) })),
    userVerification: "discouraged",
  };
}

export type SecondFactorUsed = "totp" | "recovery_code" | "security_key" | "duo";

/**
 * Checks a second factor for `user`. `challengeKey` names the WebAuthn challenge issued for this attempt. Returns what
 * was used, or null when it didn't verify. A security key whose counter went backwards (a cloned authenticator) is
 * refused, logged and reported to the person by email. When the account requires Duo, only a finished Duo prompt counts
 * (throws 409 `duo_pending` while it isn't finished).
 */
export async function verifySecondFactor(req: Request, user: UserRow, f: SecondFactor, challengeKey: string): Promise<SecondFactorUsed | null> {
  if (duoRequired(user)) return f.duo && consumeDuo(String(f.duo), user.id) ? "duo" : null;
  if (f.webauthn) {
    const challenge = takeChallenge(challengeKey, user.id);
    const credId = typeof f.webauthn.rawId === "string" ? f.webauthn.rawId.replace(/=+$/, "").replace(/\+/g, "-").replace(/\//g, "_") : "";
    const cred = one<WebAuthnCredentialRow>("SELECT * FROM webauthn_credentials WHERE credential_id = ? AND user_id = ?", credId, user.id);
    if (!challenge || !cred) return null;
    const rp = relyingParty(req);
    let v;
    try {
      v = await verifyAuthenticationResponse(f.webauthn, { challenge, origins: [rp.origin], rpId: rp.rpId, credential: { id: cred.credential_id, publicKey: cred.public_key, signCount: cred.sign_count } });
    } catch (e) {
      if (e instanceof WebAuthnError) {
        logger.info("security key assertion refused", { check: e.code, userId: user.id });
        return null;
      }
      throw e;
    }
    if (v.cloneWarning) {
      logActivity(req, user.account_id, user.id, "mfa.security_key_clone_warning", { type: "user", id: user.id }, { key: cred.name, stored: cred.sign_count, received: v.signCount });
      void sendMail({
        to: user.email,
        subject: "A security key on your OpenPassword account may have been copied",
        title: "Security key refused",
        paragraphs: [
          `Your security key “${cred.name}” was just used to sign in, but its signature counter went backwards (${v.signCount} after ${cred.sign_count}). That happens when a key has been cloned, so the sign-in was refused.`,
          "If you didn't just sign in, change your account password, remove this key in Settings → Security, and add a new one.",
        ],
        action: { label: "Open OpenPassword", url: `${appUrl(req)}/app` },
      });
      return null;
    }
    run("UPDATE webauthn_credentials SET sign_count = ?, last_used_at = ? WHERE id = ?", v.signCount, Date.now(), cred.id);
    return "security_key";
  }
  if (f.recoveryCode) return redeemRecoveryCode(user, String(f.recoveryCode)) ? "recovery_code" : null;
  if (f.code && user.mfa_secret && user.mfa_enabled_at) return (await checkTotp(user, String(f.code))) ? "totp" : null;
  return null;
}

/** Hash used to key a challenge to an MFA token without storing the token. */
export const mfaChallengeKey = (tokenHash: string) => `mfa:${tokenHash}`;

export function newMfaTokenRow(userId: string, deviceName: string, purpose: "signin" | "recovery"): string {
  const token = crypto.randomBytes(24).toString("base64url");
  run("DELETE FROM mfa_challenges WHERE expires_at < ?", Date.now());
  run("INSERT INTO mfa_challenges (token_hash, user_id, device_name, expires_at, purpose) VALUES (?,?,?,?,?)", sha256hex(token), userId, deviceName, Date.now() + 5 * 60_000, purpose);
  return token;
}
