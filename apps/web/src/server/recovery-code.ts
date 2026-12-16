import "server-only";
import crypto from "node:crypto";
import { srpDecoyVerifier, srpServerStart, srpServerVerify, type EncBlob, type RecoveryCodeStatus } from "@openpassword/core";
import { all, one, run, serialized } from "./db";
import { duoRequired } from "./duo";
import { HttpError, accountById, appUrl, clientIp, logActivity, serverSecret, sha256hex, type AccountRow, type UserRow } from "./http";
import { sendMail } from "./mail";
import { msg } from "@openpassword/core";

/**
 * Recovery codes (individual and family accounts) — see docs/recovery-codes.md.
 *
 *   start   email + code id             → emails a 6-digit code; SRP handshake against the code's verifier
 *   verify  emailed code + SRP proof    → (waits out the code's delay) → two-factor challenge, or ready
 *   mfa     second factor               → ready
 *   ready:  the account key wrapped by the code + the keyset are released with a one-time token
 *   complete new password/Secret Key    → credentials replaced, every session ended, this device signed in
 *
 * Anti-takeover rules: the code alone isn't enough (the email inbox and, when on, the second factor are needed too);
 * no recovery within an hour of the person signing in; any full sign-in cancels a recovery in progress and locks the
 * code for 24 hours, as does running out of email-code attempts; per-IP, per-email and per-code rate limits; and
 * emails to the person (and to the owners of a family account) at every step.
 */

export const LOCKOUT_MS = 24 * 3600_000;
const RECENT_SIGNIN_MS = 3600_000;
const ATTEMPT_TTL = 30 * 60_000;
const MAX_EMAIL_ATTEMPTS = 5;
export const DELAY_CHOICES = [0, 24, 72];

export interface RecoveryCodeRow {
  user_id: string;
  code_id: string;
  srp_verifier: string;
  enc_sym_key: string;
  enc_code_backup: string;
  delay_hours: number;
  created_at: number;
  last_used_at: number | null;
  aborted_at: number | null;
}

export interface AttemptRow {
  id: string;
  user_id: string;
  code_id: string;
  email_code_hash: string;
  email_attempts: number;
  srp: string | null;
  stage: "email" | "waiting" | "mfa" | "ready" | "done" | "aborted";
  token_hash: string | null;
  mfa_token_hash: string | null;
  ready_at: number;
  ip: string | null;
  created_at: number;
  expires_at: number;
}

/** Recovery codes are for people who can't ask an administrator: individual and family accounts (teams keep admin recovery). */
export const recoveryCodesAllowed = (u: UserRow, a: AccountRow | undefined) =>
  !!a && (a.type === "individual" || a.type === "family") && u.kind === "person" && u.auth_method === "password";

export function recoveryCodeStatus(userId: string): RecoveryCodeStatus | null {
  const r = one<RecoveryCodeRow>("SELECT * FROM recovery_codes WHERE user_id = ?", userId);
  return r ? { createdAt: r.created_at, lastUsedAt: r.last_used_at, delayHours: r.delay_hours } : null;
}

const when = (t: number) => new Date(t).toUTCString().replace(/:\d\d GMT$/, " UTC");

/** Owners/admins of a family account other than the person, to tell about a recovery. */
function familyOrganizers(u: UserRow): { email: string; name: string }[] {
  const a = accountById(u.account_id);
  if (a?.type !== "family") return [];
  return all<{ email: string; name: string }>("SELECT email, name FROM users WHERE account_id = ? AND id != ? AND role IN ('owner','admin') AND state = 'active' AND kind = 'person'", u.account_id, u.id);
}

/**
 * A full sign-in by the person cancels any recovery in progress (they still have their details) and locks the code for
 * 24 hours, so a stolen code can't be retried right away. Called from completeSignin.
 */
export function abortRecoveryCodeAttempts(req: Request, user: UserRow, device: string) {
  const open = all<AttemptRow>("SELECT * FROM recovery_code_attempts WHERE user_id = ? AND stage NOT IN ('done','aborted') AND expires_at > ?", user.id, Date.now());
  if (!open.length) return;
  const now = Date.now();
  run("UPDATE recovery_code_attempts SET stage = 'aborted', token_hash = NULL, srp = NULL WHERE user_id = ? AND stage NOT IN ('done','aborted')", user.id);
  run("UPDATE recovery_codes SET aborted_at = ? WHERE user_id = ?", now, user.id);
  logActivity(req, user.account_id, user.id, "recovery_code.cancelled_by_signin", { type: "user", id: user.id }, { device });
  void sendMail({
    to: user.email,
    subject: "A recovery of your OpenPassword account was cancelled",
    title: "Recovery cancelled",
    paragraphs: [
      `Someone had started recovering your account with your recovery code. Because you just signed in on ${device}, the recovery was cancelled and the code can't be used again until ${when(now + LOCKOUT_MS)}.`,
      "If you didn't start that recovery, someone has your recovery code: replace it now in Settings → Security, and consider changing your email account's password.",
    ],
    action: { label: "Open OpenPassword", url: `${appUrl(req)}/app` },
  });
}

/** A one-time secret, returned once and stored hashed. */
const secret = () => crypto.randomBytes(24).toString("base64url");

/**
 * Step 1. The answer has the same shape whether or not the email and code id match an account, so it can't be used to
 * find out who has a recovery code; only a matching request emails anything.
 */
export async function startRecoveryCode(req: Request, email: string, codeId: string): Promise<{ attemptId: string; B: string }> {
  const now = Date.now();
  run("DELETE FROM recovery_code_attempts WHERE expires_at < ?", now - 7 * 864e5);
  const u = one<UserRow>("SELECT * FROM users WHERE email = ?", email);
  const rc = u ? one<RecoveryCodeRow>("SELECT * FROM recovery_codes WHERE user_id = ?", u.id) : undefined;
  const matches = !!u && !!rc && crypto.timingSafeEqual(Buffer.from(sha256hex(rc.code_id)), Buffer.from(sha256hex(codeId)));
  if (!matches || !u || !rc || !recoveryCodesAllowed(u, accountById(u.account_id)) || u.state !== "active") {
    const decoy = await srpServerStart(await srpDecoyVerifier(serverSecret().toString("hex") + "rc:" + email + codeId));
    return { attemptId: crypto.randomBytes(18).toString("base64url"), B: decoy.B };
  }
  // The person holds the code from here on: it's fine to say why it can't be used right now.
  if (rc.aborted_at && now - rc.aborted_at < LOCKOUT_MS) {
    throw new HttpError(409, "recovery_code_locked", `A recovery with this code was cancelled recently. For your security it can be used again after ${when(rc.aborted_at + LOCKOUT_MS)}.`, { extra: { until: rc.aborted_at + LOCKOUT_MS } });
  }
  if (u.last_auth_at && now - u.last_auth_at < RECENT_SIGNIN_MS) {
    throw new HttpError(409, "recently_signed_in", `This account was signed in to less than an hour ago. If that was you, you don't need a recovery code. Otherwise, try again after ${when(u.last_auth_at + RECENT_SIGNIN_MS)}.`, { extra: { until: u.last_auth_at + RECENT_SIGNIN_MS } });
  }
  // A recovery that's waiting out the code's delay keeps its clock; anything else starts over.
  const waiting = one<AttemptRow>("SELECT * FROM recovery_code_attempts WHERE user_id = ? AND stage = 'waiting' AND expires_at > ? ORDER BY created_at DESC", u.id, now);
  run("UPDATE recovery_code_attempts SET stage = 'aborted', token_hash = NULL, srp = NULL WHERE user_id = ? AND stage NOT IN ('done','aborted')", u.id);
  const readyAt = waiting ? waiting.ready_at : now + rc.delay_hours * 3600_000;
  const id = crypto.randomBytes(18).toString("base64url");
  const code = String(crypto.randomInt(0, 1_000_000)).padStart(6, "0");
  const hs = await srpServerStart(rc.srp_verifier);
  run(
    `INSERT INTO recovery_code_attempts (id, user_id, code_id, email_code_hash, srp, stage, ready_at, ip, created_at, expires_at)
     VALUES (?,?,?,?,?,'email',?,?,?,?)`,
    id, u.id, rc.code_id, sha256hex(`${id}:${code}`), JSON.stringify(hs), readyAt, clientIp(req), waiting?.created_at ?? now, Math.max(now + ATTEMPT_TTL, readyAt + 7 * 864e5),
  );
  logActivity(req, u.account_id, u.id, "recovery_code.start", { type: "user", id: u.id }, { delayHours: rc.delay_hours });
  const ip = clientIp(req);
  await sendMail({
    to: u.email,
    subject: "Your OpenPassword recovery code is being used",
    title: "Confirm your account recovery",
    paragraphs: [
      `Someone${ip ? ` (IP ${ip})` : ""} is using your recovery code to reset your OpenPassword account password and Secret Key. If that's you, enter this code to continue:`,
      code,
      "The code expires in 30 minutes.",
      "If it wasn't you, sign in to OpenPassword now: that cancels the recovery. Then replace your recovery code in Settings → Security — someone has a copy of it.",
    ],
  });
  return { attemptId: id, B: hs.B };
}

function attemptFor(id: unknown): AttemptRow {
  const a = one<AttemptRow>("SELECT * FROM recovery_code_attempts WHERE id = ?", String(id ?? ""));
  if (!a || a.stage === "done" || a.stage === "aborted" || (a.expires_at < Date.now() && a.stage !== "waiting")) {
    throw new HttpError(400, "recovery_expired", msg("This recovery attempt expired or was cancelled. Start again."));
  }
  return a;
}

function abortAttempt(a: AttemptRow, lock: boolean) {
  run("UPDATE recovery_code_attempts SET stage = 'aborted', token_hash = NULL, srp = NULL WHERE id = ?", a.id);
  if (lock) run("UPDATE recovery_codes SET aborted_at = ? WHERE user_id = ?", Date.now(), a.user_id);
}

/** Issues the one-time token that releases the wrapped account key and allows completing. */
function ready(a: AttemptRow, u: UserRow) {
  const token = secret();
  run("UPDATE recovery_code_attempts SET stage = 'ready', token_hash = ?, mfa_token_hash = NULL, expires_at = ? WHERE id = ?", sha256hex(token), Date.now() + ATTEMPT_TTL, a.id);
  const rc = one<RecoveryCodeRow>("SELECT * FROM recovery_codes WHERE user_id = ?", u.id)!;
  return { ready: true as const, token, encSymKey: JSON.parse(rc.enc_sym_key) as EncBlob, keyset: JSON.parse(u.keyset) };
}

export type VerifyOutcome =
  | { M2: string; waiting: true; readyAt: number }
  | { M2: string; mfaRequired: true; attempt: AttemptRow; user: UserRow }
  | ({ M2: string } & ReturnType<typeof ready>);

/** Step 2: the emailed code and the SRP proof of the recovery code. */
export async function verifyRecoveryCode(req: Request, b: { attemptId: string; emailCode: string; A: string; M1: string }): Promise<VerifyOutcome> {
  // The emailed code is checked and counted, and the SRP handshake taken, in one step (see serialized): concurrent
  // requests can't get more guesses or use the handshake twice.
  const { a, u, hs } = serialized(() => takeForVerify(req, b));
  const rc = one<RecoveryCodeRow>("SELECT * FROM recovery_codes WHERE user_id = ?", u.id);
  const r = hs && rc && rc.code_id === a.code_id ? await srpServerVerify(rc.srp_verifier, hs, String(b.A ?? ""), String(b.M1 ?? "")).catch(() => null) : null;
  return afterProof(req, a, u, r);
}

function takeForVerify(req: Request, b: { attemptId: string; emailCode: string }) {
  const a = attemptFor(b.attemptId);
  if (a.stage !== "email") throw new HttpError(400, "recovery_expired", msg("This recovery attempt expired or was cancelled. Start again."));
  const u = one<UserRow>("SELECT * FROM users WHERE id = ?", a.user_id)!;
  if (a.email_attempts >= MAX_EMAIL_ATTEMPTS || a.email_code_hash !== sha256hex(`${a.id}:${String(b.emailCode ?? "").replace(/\s/g, "")}`)) {
    run("UPDATE recovery_code_attempts SET email_attempts = email_attempts + 1 WHERE id = ?", a.id);
    if (a.email_attempts + 1 >= MAX_EMAIL_ATTEMPTS) {
      abortAttempt(a, true);
      logActivity(req, u.account_id, u.id, "recovery_code.locked", { type: "user", id: u.id }, { reason: "email_code" });
      throw new HttpError(400, "recovery_code_locked", `Too many wrong codes. For your security this recovery code can't be used until ${when(Date.now() + LOCKOUT_MS)}.`);
    }
    throw new HttpError(400, "code_invalid", msg("That code isn't right. Check the email we just sent."));
  }
  const hs = a.srp ? (JSON.parse(a.srp) as { b: string; B: string }) : null;
  run("UPDATE recovery_code_attempts SET srp = NULL WHERE id = ?", a.id); // single use
  return { a, u, hs };
}

function afterProof(req: Request, a: AttemptRow, u: UserRow, r: { M2: string } | null): VerifyOutcome {
  if (!r) {
    abortAttempt(a, true);
    logActivity(req, u.account_id, u.id, "recovery_code.failed", { type: "user", id: u.id }, { reason: "proof" });
    throw new HttpError(401, "bad_credentials", msg("That recovery code didn't work. Start again."));
  }
  const now = Date.now();
  if (now < a.ready_at) {
    run("UPDATE recovery_code_attempts SET stage = 'waiting' WHERE id = ?", a.id);
    logActivity(req, u.account_id, u.id, "recovery_code.waiting", { type: "user", id: u.id }, { readyAt: a.ready_at });
    void sendMail({
      to: u.email,
      subject: `Your OpenPassword account can be recovered after ${when(a.ready_at)}`,
      title: "Recovery waiting",
      paragraphs: [
        `Your recovery code is set to wait ${Math.round((a.ready_at - a.created_at) / 3600_000)} hours before it can reset your account. Come back after ${when(a.ready_at)} and use it again to finish.`,
        "If this wasn't you, sign in to OpenPassword before then: that cancels the recovery. Then replace your recovery code.",
      ],
    });
    return { M2: r.M2, waiting: true, readyAt: a.ready_at };
  }
  if (u.mfa_enabled_at || duoRequired(u)) {
    run("UPDATE recovery_code_attempts SET stage = 'mfa' WHERE id = ?", a.id);
    return { M2: r.M2, mfaRequired: true, attempt: a, user: u };
  }
  return { M2: r.M2, ...ready(a, u) };
}

/** Step 2b, after a second factor checked out for the attempt's MFA token. */
export function attemptForMfa(attemptId: unknown, mfaTokenHash: string): { attempt: AttemptRow; user: UserRow } {
  const a = attemptFor(attemptId);
  if (a.stage !== "mfa" || !a.mfa_token_hash || a.mfa_token_hash !== mfaTokenHash) throw new HttpError(400, "recovery_expired", msg("This recovery attempt expired or was cancelled. Start again."));
  return { attempt: a, user: one<UserRow>("SELECT * FROM users WHERE id = ?", a.user_id)! };
}

export const readyAfterMfa = (a: AttemptRow, u: UserRow) => ready(a, u);

/** Step 3: the attempt must be ready and the token match; marks it done (so the sign-in that follows doesn't cancel it). */
export function takeReadyAttempt(attemptId: unknown, token: unknown): { attempt: AttemptRow; user: UserRow } {
  const a = attemptFor(attemptId);
  const expired = () => new HttpError(400, "recovery_expired", msg("This recovery attempt expired or was cancelled. Start again."));
  if (a.stage !== "ready" || !a.token_hash || a.token_hash !== sha256hex(String(token ?? "")) || a.expires_at < Date.now()) throw expired();
  // single use, also when two requests (on any server process) present the token together
  if (!Number(run("UPDATE recovery_code_attempts SET stage = 'done', token_hash = NULL WHERE id = ? AND stage = 'ready' AND token_hash = ?", a.id, a.token_hash).changes)) throw expired();
  return { attempt: a, user: one<UserRow>("SELECT * FROM users WHERE id = ?", a.user_id)! };
}

export function notifyRecovered(req: Request, u: UserRow, device: string) {
  const ip = clientIp(req);
  void sendMail({
    to: u.email,
    subject: "Your OpenPassword account was recovered with your recovery code",
    title: "Account recovered",
    paragraphs: [
      `Your account password and Secret Key were just replaced using your recovery code, on ${device}${ip ? ` (IP ${ip})` : ""}. Every other device was signed out and needs the new details.`,
      "Your recovery code still works. If anyone else could have seen it, replace it in Settings → Security.",
      "If you didn't do this, contact the people who run your OpenPassword server right away.",
    ],
    action: { label: "Open OpenPassword", url: `${appUrl(req)}/app` },
  });
  for (const o of familyOrganizers(u)) {
    void sendMail({
      to: o.email,
      subject: `${u.name} recovered their OpenPassword account`,
      title: "Account recovered with a recovery code",
      paragraphs: [`${u.name} (${u.email}) just reset their account password and Secret Key with their recovery code. If that's unexpected, check with them.`],
    });
  }
}
