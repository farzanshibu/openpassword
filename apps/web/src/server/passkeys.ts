import "server-only";
import crypto from "node:crypto";
import {
  ACCOUNT_PASSKEY_PRF_INPUT,
  WEBAUTHN_ALGORITHMS,
  WebAuthnError,
  verifyAuthenticationResponse,
  verifyRegistrationResponse,
  type AccountPasskeyInfo,
  type AuthenticationResponseJSON,
  type CreationOptionsJSON,
  type EncBlob,
  type RegistrationResponseJSON,
  type RequestOptionsJSON,
} from "@openpassword/core";
import { all, one, run, tx } from "./db";
import { HttpError, accountById, appUrl, logActivity, newId, policiesOf, userById, type UserRow } from "./http";
import { logger } from "./log";
import { sendMail } from "./mail";
import { relyingParty } from "./mfa";
import { ssoForAccountId } from "./sso";
import { msg } from "@openpassword/core";

/**
 * Passkeys that sign in to and unlock an account. The server keeps each one's public key and the account key wrapped by
 * a key only the authenticator can derive (PRF; see @openpassword/core account-passkey.ts). It checks the signature, demands
 * user verification, and applies the same account rules as a password sign-in.
 */

export interface PasskeyRow {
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
  prf_salt: string;
  enc_sym_key: string;
  created_at: number;
  last_used_at: number | null;
}

export const MAX_PASSKEYS = 10;
const CHALLENGE_TTL = 5 * 60_000;

export const toPasskey = (r: PasskeyRow): AccountPasskeyInfo => ({ id: r.id, name: r.name, createdAt: r.created_at, lastUsedAt: r.last_used_at, synced: !!r.backup_eligible });

export const passkeysOf = (userId: string) => all<PasskeyRow>("SELECT * FROM account_passkeys WHERE user_id = ? ORDER BY created_at", userId);

/** Removes every passkey of a person (their account keys were replaced, so the wrapped keys no longer open anything). */
export function removeAllPasskeys(userId: string): number {
  run("DELETE FROM passkey_challenges WHERE user_id = ?", userId);
  return Number(run("DELETE FROM account_passkeys WHERE user_id = ?", userId).changes);
}

/** A sentence for "your password changed" emails: passkeys keep working, so say which ones exist. */
export function passkeyReminder(userId: string): string[] {
  const names = passkeysOf(userId).map((p) => `“${p.name}”`);
  if (!names.length) return [];
  return [`Passkeys on your account can still sign in: ${names.join(", ")}. Remove any you don't recognise (or that were on a lost device) in Settings → Security.`];
}

/** Throws when this person may not have or use account passkeys. */
export function assertPasskeysAllowed(user: UserRow) {
  if (user.kind !== "person") throw new HttpError(403, "passkeys_unavailable", msg("Service accounts can't use passkeys."));
  if (user.auth_method === "sso") throw new HttpError(403, "sso", msg("Your account signs in with single sign-on, so it doesn't use passkeys."));
  if (!policiesOf(user.account_id).passkeySignIn) throw new HttpError(403, "passkeys_disabled", msg("Your administrator has turned off passkey sign-in."));
  // When the team must use single sign-on, only owners (who keep a password in case the identity provider fails) may.
  const sso = ssoForAccountId(user.account_id);
  if (sso.enabled && sso.enforce && user.role !== "owner") throw new HttpError(403, "sso_required", msg("Your team signs in with single sign-on, so passkey sign-in is off."));
}

// ───────────────────────────── challenges ─────────────────────────────

function newChallenge(key: string, userId: string | null): string {
  const challenge = crypto.randomBytes(32).toString("base64url");
  run("DELETE FROM passkey_challenges WHERE expires_at < ?", Date.now());
  run("INSERT INTO passkey_challenges (key, user_id, challenge, expires_at) VALUES (?,?,?,?) ON CONFLICT(key) DO UPDATE SET user_id = excluded.user_id, challenge = excluded.challenge, expires_at = excluded.expires_at", key, userId, challenge, Date.now() + CHALLENGE_TTL);
  return challenge;
}

/** Single use: deleted whether or not the response verifies. */
function takeChallenge(key: string): string | null {
  const r = one<{ challenge: string; expires_at: number }>("DELETE FROM passkey_challenges WHERE key = ? RETURNING challenge, expires_at", key);
  return r && r.expires_at > Date.now() ? r.challenge : null;
}

/** The user handle: opaque, and different from the security keys' one so neither replaces the other on a device. */
const userHandle = (userId: string) => crypto.createHmac("sha256", "opw-account-passkey").update(userId).digest().subarray(0, 16).toString("base64url");

// ───────────────────────────── registration ─────────────────────────────

/** Keyed to the session that proved the password, so only it can finish adding the passkey. */
const registerKey = (sessionId: string) => `register:${sessionId}`;

export function passkeyCreationOptions(req: Request, user: UserRow, sessionId: string): CreationOptionsJSON {
  const rp = relyingParty(req);
  const existing = passkeysOf(user.id);
  if (existing.length >= MAX_PASSKEYS) throw new HttpError(409, "too_many_passkeys", `You can add up to ${MAX_PASSKEYS} passkeys. Remove one first.`);
  return {
    challenge: newChallenge(registerKey(sessionId), user.id),
    rp: { id: rp.rpId, name: rp.name },
    user: { id: userHandle(user.id), name: user.email, displayName: user.name },
    pubKeyCredParams: WEBAUTHN_ALGORITHMS.map((alg) => ({ type: "public-key" as const, alg })),
    timeout: 120_000,
    excludeCredentials: existing.map((k) => ({ type: "public-key" as const, id: k.credential_id, transports: JSON.parse(k.transports) as string[] })),
    authenticatorSelection: { residentKey: "required", userVerification: "required" },
    attestation: "none",
    extensions: { prf: { eval: { first: ACCOUNT_PASSKEY_PRF_INPUT } } },
  };
}

function wrappedKey(v: unknown): EncBlob {
  const b = v as Partial<EncBlob> | undefined;
  // AES-GCM: a 12-byte IV, and a 32-byte key plus its 16-byte tag
  if (!b || typeof b.iv !== "string" || typeof b.ct !== "string" || Buffer.from(b.iv, "base64").length !== 12 || Buffer.from(b.ct, "base64").length !== 48) {
    throw new HttpError(400, "invalid", "Invalid wrapped account key");
  }
  return { iv: b.iv, ct: b.ct };
}

export async function addPasskey(req: Request, user: UserRow, sessionId: string, b: { name?: unknown; credential: RegistrationResponseJSON; encSymKey?: unknown }): Promise<PasskeyRow> {
  const challenge = takeChallenge(registerKey(sessionId));
  if (!challenge) throw new HttpError(400, "webauthn_expired", msg("That took too long. Try adding the passkey again."));
  const enc = wrappedKey(b.encSymKey);
  const rp = relyingParty(req);
  let v;
  try {
    v = await verifyRegistrationResponse(b.credential, { challenge, origins: [rp.origin], rpId: rp.rpId, requireUserVerification: true });
  } catch (e) {
    if (!(e instanceof WebAuthnError)) throw e;
    logger.info("passkey registration refused", { check: e.code, userId: user.id });
    throw new HttpError(400, "webauthn_invalid", e.code === "user_verification" ? msg("The passkey must verify it's you (PIN, fingerprint or face). Use an authenticator that can.") : msg("The passkey's response couldn't be verified. Try again."));
  }
  const row: PasskeyRow = {
    id: newId(),
    user_id: user.id,
    credential_id: v.credentialId,
    public_key: v.publicKey,
    algorithm: v.algorithm,
    sign_count: v.signCount,
    transports: JSON.stringify(v.transports),
    aaguid: v.aaguid,
    backup_eligible: v.backupEligible ? 1 : 0,
    name: String(b.name ?? "").trim().slice(0, 60) || "Passkey",
    prf_salt: ACCOUNT_PASSKEY_PRF_INPUT,
    enc_sym_key: JSON.stringify(enc),
    created_at: Date.now(),
    last_used_at: null,
  };
  tx(() => {
    if (one("SELECT 1 FROM account_passkeys WHERE credential_id = ?", row.credential_id)) throw new HttpError(409, "exists", msg("This passkey is already registered."));
    if (passkeysOf(user.id).length >= MAX_PASSKEYS) throw new HttpError(409, "too_many_passkeys", `You can add up to ${MAX_PASSKEYS} passkeys. Remove one first.`);
    run(
      `INSERT INTO account_passkeys (id, user_id, credential_id, public_key, algorithm, sign_count, transports, aaguid, backup_eligible, name, prf_salt, enc_sym_key, created_at)
       VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)`,
      row.id, row.user_id, row.credential_id, row.public_key, row.algorithm, row.sign_count, row.transports, row.aaguid, row.backup_eligible, row.name, row.prf_salt, row.enc_sym_key, row.created_at,
    );
  });
  return row;
}

// ───────────────────────────── sign-in ─────────────────────────────

/** Options without a list of credentials: the authenticator offers its own, so no email address is needed or probed. */
export function passkeyRequestOptions(req: Request): { challengeId: string; options: RequestOptionsJSON } {
  const challengeId = crypto.randomBytes(18).toString("base64url");
  return {
    challengeId,
    options: {
      challenge: newChallenge(`signin:${challengeId}`, null),
      rpId: relyingParty(req).rpId,
      timeout: 120_000,
      allowCredentials: [],
      userVerification: "required",
      extensions: { prf: { eval: { first: ACCOUNT_PASSKEY_PRF_INPUT } } },
    },
  };
}

/**
 * Verifies a passkey sign-in and returns who it is and their wrapped account key. A passkey whose counter went
 * backwards (a cloned authenticator) is refused, logged and reported, like a cloned security key.
 */
export async function verifyPasskeySignin(req: Request, challengeId: unknown, assertion: AuthenticationResponseJSON): Promise<{ user: UserRow; passkey: PasskeyRow }> {
  const challenge = takeChallenge(`signin:${String(challengeId ?? "")}`);
  if (!challenge) throw new HttpError(400, "webauthn_expired", msg("That took too long. Try signing in with your passkey again."));
  const credId = typeof assertion?.rawId === "string" ? assertion.rawId.replace(/=+$/, "").replace(/\+/g, "-").replace(/\//g, "_") : "";
  const cred = one<PasskeyRow>("SELECT * FROM account_passkeys WHERE credential_id = ?", credId);
  if (!cred) throw new HttpError(401, "passkey_unknown", msg("That passkey isn't set up for an account on this server. It may have been removed."));
  const user = userById(cred.user_id)!;
  const refuse = (check: string): never => {
    logger.info("passkey sign-in refused", { check, userId: user.id });
    logActivity(req, user.account_id, user.id, "signin.failed", { type: "user", id: user.id }, { reason: "passkey" });
    throw new HttpError(401, "passkey_invalid", msg("That passkey couldn't be verified. Try again, or sign in with your password."));
  };
  const rp = relyingParty(req);
  let v;
  try {
    v = await verifyAuthenticationResponse(assertion, { challenge, origins: [rp.origin], rpId: rp.rpId, requireUserVerification: true, credential: { id: cred.credential_id, publicKey: cred.public_key, signCount: cred.sign_count } });
  } catch (e) {
    if (!(e instanceof WebAuthnError)) throw e;
    return refuse(e.code);
  }
  // discoverable sign-in: the authenticator must say which account the credential is for, and it must be this one
  if (String(assertion.response.userHandle ?? "").replace(/=+$/, "") !== userHandle(user.id)) return refuse("user_handle");
  if (v.cloneWarning) {
    logActivity(req, user.account_id, user.id, "passkey.clone_warning", { type: "user", id: user.id }, { key: cred.name, stored: cred.sign_count, received: v.signCount });
    void sendMail({
      to: user.email,
      subject: "A passkey on your OpenPassword account may have been copied",
      title: "Passkey refused",
      paragraphs: [
        `Your passkey “${cred.name}” was just used to sign in, but its signature counter went backwards (${v.signCount} after ${cred.sign_count}). That happens when an authenticator has been cloned, so the sign-in was refused.`,
        "If you didn't just sign in, change your account password, remove this passkey in Settings → Security, and add a new one.",
      ],
      action: { label: "Open OpenPassword", url: `${appUrl(req)}/app` },
    });
    throw new HttpError(401, "passkey_invalid", msg("That passkey couldn't be verified. Try again, or sign in with your password."));
  }
  run("UPDATE account_passkeys SET sign_count = ?, last_used_at = ? WHERE id = ?", v.signCount, Date.now(), cred.id);
  return { user, passkey: cred };
}

export function notifyPasskeyAdded(req: Request, user: UserRow, name: string) {
  void sendMail({
    to: user.email,
    subject: "A passkey was added to your OpenPassword account",
    title: "Passkey added",
    paragraphs: [
      `The passkey “${name}” can now sign in to and unlock your ${accountById(user.account_id)?.name ?? "OpenPassword"} account, without your password or Secret Key.`,
      "If you didn't add it, remove it in Settings → Security and change your account password right away.",
    ],
    action: { label: "Open OpenPassword", url: `${appUrl(req)}/app` },
  });
}
