import "server-only";
import crypto from "node:crypto";
import type { SignupConfig } from "@openpassword/core";
import { one, run, serialized } from "./db";
import { HttpError, sha256hex } from "./http";
import { sendMail } from "./mail";
import { msg } from "@openpassword/core";

/** "true"/"false"-style environment flags; anything other than an explicit "off" value counts as on. */
function flag(v: string | undefined, fallback: boolean): boolean {
  if (v === undefined || v.trim() === "") return fallback;
  return !/^(0|false|no|off)$/i.test(v.trim());
}

/**
 * Server-wide sign-up rules for self-hosting:
 *  - ALLOW_SIGNUPS (default true): when false, new accounts need an invitation — except the very first account
 *    on a fresh server, so the owner can always get started.
 *  - SIGNUP_EMAIL_VERIFICATION (default true): new accounts confirm their email address with a 6-digit code.
 *    Invitations (sent to the address) and single sign-on (verified by the identity provider) already prove it.
 */
export function signupConfig(): SignupConfig {
  const open = flag(process.env.ALLOW_SIGNUPS, true) || !one("SELECT 1 FROM accounts LIMIT 1");
  return { open, emailVerification: flag(process.env.SIGNUP_EMAIL_VERIFICATION, true) };
}

export function requireSignupsOpen() {
  if (!signupConfig().open) throw new HttpError(403, "signups_closed", msg("This server isn't accepting new accounts. Ask an administrator for an invitation."));
}

const CODE_TTL = 15 * 60_000;
const TOKEN_TTL = 60 * 60_000;
const MAX_ATTEMPTS = 5;

interface VerificationRow {
  id: string;
  email: string;
  code_hash: string;
  token_hash: string | null;
  attempts: number;
  verified_at: number | null;
  expires_at: number;
}

/**
 * Emails a code to the address. The response is the same whether or not the address already has an account
 * (so this can't be used to find out who has one); in that case the email says so instead of carrying a code.
 */
export async function startEmailVerification(email: string, signinUrl: string) {
  const now = Date.now();
  run("DELETE FROM email_verifications WHERE expires_at < ?", now);
  const id = crypto.randomBytes(16).toString("base64url");
  const code = String(crypto.randomInt(0, 1_000_000)).padStart(6, "0");
  const exists = !!one("SELECT 1 FROM users WHERE email = ?", email);
  run(
    "INSERT INTO email_verifications (id, email, code_hash, expires_at, created_at) VALUES (?,?,?,?,?)",
    id, email, exists ? "" : sha256hex(`${id}:${code}`), now + CODE_TTL, now,
  );
  if (exists) {
    await sendMail({
      to: email,
      subject: "You already have an OpenPassword account",
      title: "You already have an account",
      paragraphs: [
        `Someone tried to create a new OpenPassword account with ${email}, but this address already has one.`,
        "Sign in instead. If you can't, ask an administrator of your account to recover it. If this wasn't you, you can ignore this email.",
      ],
      action: { label: "Sign in", url: signinUrl },
    });
  } else {
    await sendMail({
      to: email,
      subject: "Confirm your email address for OpenPassword",
      title: "Your verification code",
      paragraphs: ["Enter this code to finish creating your OpenPassword account:", code, "The code expires in 15 minutes. If you didn't try to create an account, you can ignore this email."],
    });
  }
  return { verificationId: id, expiresAt: now + CODE_TTL };
}

/** Checks the emailed code; returns a one-time token the signup request presents. */
export function verifyEmailCode(verificationId: string, code: string): { emailToken: string } {
  // one step (see serialized), so concurrent guesses can't exceed MAX_ATTEMPTS
  return serialized(() => checkEmailCode(verificationId, code));
}

function checkEmailCode(verificationId: string, code: string): { emailToken: string } {
  const row = one<VerificationRow>("SELECT * FROM email_verifications WHERE id = ?", verificationId);
  const now = Date.now();
  if (!row || row.expires_at < now || row.attempts >= MAX_ATTEMPTS || row.token_hash) {
    throw new HttpError(400, "code_expired", msg("That code has expired. Send a new one."));
  }
  if (!row.code_hash || row.code_hash !== sha256hex(`${verificationId}:${code}`)) {
    run("UPDATE email_verifications SET attempts = attempts + 1 WHERE id = ?", verificationId);
    throw new HttpError(400, "code_invalid", msg("That code isn't right. Check the email and try again."));
  }
  const secret = crypto.randomBytes(24).toString("base64url");
  run("UPDATE email_verifications SET token_hash = ?, verified_at = ?, expires_at = ? WHERE id = ?", sha256hex(secret), now, now + TOKEN_TTL, verificationId);
  return { emailToken: `${verificationId}.${secret}` };
}

/** Used by the signup request: the token must be for this address, unexpired and unused. Call inside the signup transaction. */
export function consumeEmailToken(email: string, token: unknown) {
  const [id, secret] = String(token ?? "").split(".");
  const row = id && secret ? one<VerificationRow>("SELECT * FROM email_verifications WHERE id = ?", id) : undefined;
  if (!row || !row.token_hash || row.token_hash !== sha256hex(secret) || row.email !== email || row.expires_at < Date.now()) {
    throw new HttpError(400, "email_unverified", msg("Confirm your email address first."));
  }
  run("DELETE FROM email_verifications WHERE id = ?", id);
}
