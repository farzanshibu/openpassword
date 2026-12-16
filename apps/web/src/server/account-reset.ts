import "server-only";
import crypto from "node:crypto";
import type { EncBlob, Keyset } from "@openpassword/core";
import { RESET_PHRASE, type ResetPlan, type ResetStatus } from "@/lib/recovery-types";
import { deviceLabel, throttle, validateKeyset, validateSrpSetup } from "./auth";
import { endSessions, rotateCredentialStamp } from "./credentials";
import { all, one, run, serialized, tx } from "./db";
import { HttpError, accountById, appUrl, clientIp, logActivity, serverSecret, sha256hex, userById, type AccountRow, type UserRow } from "./http";
import { sendMail } from "./mail";
import { resetMfa } from "./mfa";
import { removeAllPasskeys } from "./passkeys";
import { completeSignin } from "./signin";
import { ssoOf } from "./sso";
import { removeBlobs } from "./storage";
import { syncBuiltinRoleGroups } from "./admin";
import { isWrappedKey } from "@openpassword/core";
import { msg } from "@openpassword/core";

/**
 * Starting over when every way in is lost (docs/account-security.md). The server can't decrypt anything, so the only
 * thing left is to erase the person's data and let them set up again. It takes the account's email inbox, a waiting
 * period (ACCOUNT_RESET_DELAY_HOURS, default 7 days) and can be stopped from the emails, from any signed-in device, or
 * by simply signing in. It never erases anyone else's data: cases where that could happen are refused, and left to the
 * server operator (scripts/reset-account.mjs).
 */

const CODE_TTL = 30 * 60_000;
const MAX_CODE_ATTEMPTS = 5;
const FINISH_WINDOW_MS = 7 * 864e5;
const CANCEL_LOCK_MS = 24 * 3600_000;

export interface ResetRow {
  id: string;
  user_id: string;
  email_code_hash: string | null;
  email_attempts: number;
  state: "email" | "verified" | "waiting" | "done" | "cancelled";
  operator: string | null;
  ip: string | null;
  created_at: number;
  ready_at: number | null;
  reminded_at: number | null;
  cancelled_at: number | null;
  url: string | null;
  expires_at: number;
}

export const resetEnabled = () => process.env.ALLOW_ACCOUNT_RESET !== "false";

export function resetDelayHours(): number {
  const raw = process.env.ACCOUNT_RESET_DELAY_HOURS;
  const h = raw === undefined || raw.trim() === "" ? 168 : Number(raw);
  return Number.isFinite(h) && h >= 0 ? h : 168;
}

const when = (t: number) => new Date(t).toUTCString().replace(/:\d\d GMT$/, " UTC");

/**
 * The link secrets are derived from the server secret, so every email can carry them without the server storing them.
 * scripts/reset-account.mjs derives the "finish" one the same way: keep them in step.
 */
const linkToken = (purpose: "finish" | "cancel", id: string) => crypto.createHmac("sha256", serverSecret()).update(`account-reset:${purpose}:${id}`).digest("base64url");

function checkToken(purpose: "finish" | "cancel", id: string, token: unknown): ResetRow {
  const a = Buffer.from(String(token ?? ""));
  const b = Buffer.from(linkToken(purpose, id));
  const r = a.length === b.length && crypto.timingSafeEqual(a, b) ? one<ResetRow>("SELECT * FROM account_resets WHERE id = ?", id) : undefined;
  if (!r) throw new HttpError(404, "not_found", msg("This link is no longer valid."));
  if (r.state === "cancelled") throw new HttpError(410, "reset_cancelled", msg("This request to start over was cancelled."));
  if (r.state === "done" || r.expires_at < Date.now()) throw new HttpError(410, "reset_expired", msg("This request to start over has finished or expired."));
  if (r.state === "email") throw new HttpError(404, "not_found", msg("This link is no longer valid."));
  return r;
}

const count = (sql: string, ...p: (string | number)[]) => one<{ n: number }>(sql, ...p)!.n;
const otherUsers = (u: UserRow) => count("SELECT COUNT(*) n FROM users WHERE account_id = ? AND id != ?", u.account_id, u.id);
const otherPeople = (u: UserRow) => count("SELECT COUNT(*) n FROM users WHERE account_id = ? AND id != ? AND kind = 'person'", u.account_id, u.id);
const otherActive = (u: UserRow, roles: string) => count(`SELECT COUNT(*) n FROM users WHERE account_id = ? AND id != ? AND kind = 'person' AND state = 'active' AND role IN (${roles})`, u.account_id, u.id);

/** Why self-service must refuse this person, or null. */
export function refusal(u: UserRow, a: AccountRow): string | null {
  if (u.kind !== "person") return "Service accounts can't be reset.";
  if (u.auth_method === "sso") return "You sign in with single sign-on. Ask an administrator to approve a new device for you.";
  if (u.state === "suspended") return "This account is suspended. Ask an administrator.";
  if (u.state === "recovery" || u.state === "recovery_pending") return "An administrator is already recovering this account. Ask them to finish.";
  const sso = ssoOf(a);
  if (sso.enabled && sso.enforce && u.role !== "owner") return "Your team signs in with single sign-on. Ask an administrator.";
  const people = otherPeople(u);
  if (a.type === "business" && people > 0) {
    return "This is a team account, so your data belongs to the team. Ask an owner or administrator to recover your account, or to remove you and invite you again.";
  }
  if (u.role === "owner" && people > 0 && otherActive(u, "'owner'") === 0) {
    return "You're the only owner of an account other people use, so erasing it here could strand their data. Ask the person who runs this server (docs/account-security.md).";
  }
  if (people === 0 && otherUsers(u) > 0) return "This account has service accounts that other systems depend on. Ask the person who runs this server (docs/account-security.md).";
  return null;
}

function erasedVaults(u: UserRow): string[] {
  const sole = otherUsers(u) === 0;
  return (
    sole
      ? all<{ id: string }>("SELECT id FROM vaults WHERE account_id = ?", u.account_id)
      : all<{ id: string }>("SELECT id FROM vaults WHERE account_id = ? AND type = 'personal' AND created_by = ?", u.account_id, u.id)
  ).map((v) => v.id);
}

export function resetPlan(u: UserRow): ResetPlan {
  const a = accountById(u.account_id)!;
  const sole = otherUsers(u) === 0;
  const vaults = erasedVaults(u);
  const inVaults = (table: string, extra = "") => (vaults.length ? count(`SELECT COUNT(*) n FROM ${table} WHERE vault_id IN (${vaults.map(() => "?").join(",")}) ${extra}`, ...vaults) : 0);
  return {
    email: u.email,
    name: u.name,
    accountName: a.name,
    accountType: a.type,
    wholeAccount: sole,
    vaults: vaults.length,
    items: inVaults("items", "AND deleted = 0"),
    files: inVaults("files"),
    shareLinks: sole ? count("SELECT COUNT(*) n FROM shares WHERE account_id = ?", u.account_id) : count("SELECT COUNT(*) n FROM shares WHERE created_by = ?", u.id),
    sharedVaults: sole
      ? 0
      : count(
          `SELECT COUNT(*) n FROM vaults v WHERE v.type != 'personal' AND (v.id IN (SELECT vault_id FROM vault_access WHERE user_id = ?)
             OR v.id IN (SELECT g.vault_id FROM vault_group_access g JOIN group_keys k ON k.group_id = g.group_id WHERE k.user_id = ?))`,
          u.id,
          u.id,
        ),
    passkeys: count("SELECT COUNT(*) n FROM account_passkeys WHERE user_id = ?", u.id),
    contacts: count("SELECT COUNT(*) n FROM emergency_grants WHERE grantor_id = ? AND enc_key IS NOT NULL", u.id),
    contactFor: count("SELECT COUNT(*) n FROM emergency_grants WHERE contact_id = ? AND enc_key IS NOT NULL", u.id),
    organisers:
      a.type === "family" && a.recovery_public_key
        ? all<{ name: string }>("SELECT name FROM users WHERE account_id = ? AND id != ? AND role IN ('owner','admin') AND state = 'active' AND kind = 'person'", u.account_id, u.id).map((r) => r.name)
        : [],
  };
}

function lossLines(p: ResetPlan): string {
  const n = (k: number, one_: string, many: string) => `${k} ${k === 1 ? one_ : many}`;
  return [n(p.vaults, "vault", "vaults"), n(p.items, "item", "items"), n(p.files, "attachment", "attachments"), n(p.shareLinks, "share link", "share links")].join(", ");
}

// ───────────────────────────── request ─────────────────────────────

function assertEnabled() {
  if (!resetEnabled()) throw new HttpError(403, "reset_disabled", msg("Starting over is turned off on this server. Ask the person who runs it."));
}

/** Step 1: email a code. The same answer whether or not the address has an account. */
export function startReset(req: Request, email: string): { resetId: string } {
  assertEnabled();
  throttle(`reset:${clientIp(req)}`, 30, 3600_000);
  throttle(`reset-email:${email}`, 5, 3600_000);
  const now = Date.now();
  const id = crypto.randomBytes(18).toString("base64url");
  run("DELETE FROM account_resets WHERE expires_at < ? AND state != 'waiting'", now - 30 * 864e5);
  const u = one<UserRow>("SELECT * FROM users WHERE email = ? AND kind = 'person'", email);
  if (!u) return { resetId: id };
  const code = String(crypto.randomInt(0, 1_000_000)).padStart(6, "0");
  run("INSERT INTO account_resets (id, user_id, email_code_hash, state, ip, created_at, url, expires_at) VALUES (?,?,?,'email',?,?,?,?)", id, u.id, sha256hex(`${id}:${code}`), clientIp(req), now, appUrl(req), now + CODE_TTL);
  void sendMail({
    to: u.email,
    subject: "Your code to start over on OpenPassword",
    title: "Confirm your email address",
    paragraphs: [
      "Someone asked to erase this OpenPassword account's data and start over, because every way in was lost. If that's you, enter this code to continue:",
      code,
      "The code expires in 30 minutes. Nothing is erased yet.",
      "If it wasn't you, ignore this email. Nothing happens without the code.",
    ],
  });
  return { resetId: id };
}

function statusOf(r: ResetRow): ResetStatus {
  const u = userById(r.user_id)!;
  return { resetId: r.id, token: linkToken("finish", r.id), state: r.state === "waiting" ? "waiting" : "verified", plan: resetPlan(u), readyAt: r.ready_at, delayHours: resetDelayHours() };
}

function assertAllowed(r: Pick<ResetRow, "user_id" | "operator">): UserRow {
  const u = userById(r.user_id)!;
  if (!r.operator) {
    const why = refusal(u, accountById(u.account_id)!);
    if (why) throw new HttpError(403, "reset_refused", why);
  }
  return u;
}

/** Step 2: the emailed code. Only someone with the inbox learns anything about the account from here on. */
export function verifyReset(req: Request, resetId: string, code: string): ResetStatus {
  assertEnabled();
  throttle(`reset:${clientIp(req)}`, 30, 3600_000);
  // one step (see serialized), so concurrent guesses can't exceed MAX_CODE_ATTEMPTS
  return serialized(() => checkResetCode(resetId, code));
}

function checkResetCode(resetId: string, code: string): ResetStatus {
  const now = Date.now();
  const r = one<ResetRow>("SELECT * FROM account_resets WHERE id = ? AND state = 'email'", resetId);
  const bad = new HttpError(400, "bad_code", msg("That code isn't right, or it has expired."));
  if (!r || r.expires_at < now || r.email_attempts >= MAX_CODE_ATTEMPTS) throw bad;
  if (sha256hex(`${r.id}:${code}`) !== r.email_code_hash) {
    run("UPDATE account_resets SET email_attempts = email_attempts + 1 WHERE id = ?", r.id);
    throw bad;
  }
  const u = assertAllowed(r);
  const open = one<ResetRow>("SELECT * FROM account_resets WHERE user_id = ? AND state = 'waiting' AND expires_at > ?", u.id, now);
  if (open) {
    run("DELETE FROM account_resets WHERE id = ?", r.id);
    return statusOf(open);
  }
  const cancelled = one<{ t: number | null }>("SELECT MAX(cancelled_at) t FROM account_resets WHERE user_id = ?", u.id)!.t;
  if (cancelled && now - cancelled < CANCEL_LOCK_MS) {
    throw new HttpError(409, "reset_locked", `A request to start over was cancelled recently. You can ask again after ${when(cancelled + CANCEL_LOCK_MS)}.`);
  }
  run("UPDATE account_resets SET state = 'verified', email_code_hash = NULL, expires_at = ? WHERE id = ?", now + CODE_TTL, r.id);
  return statusOf(one<ResetRow>("SELECT * FROM account_resets WHERE id = ?", r.id)!);
}

export function resetStatus(req: Request, resetId: string, token: unknown): ResetStatus {
  throttle(`reset-status:${clientIp(req)}`, 120, 3600_000);
  const r = checkToken("finish", resetId, token);
  assertAllowed(r);
  return statusOf(r);
}

const cancelAction = (url: string, id: string) => ({ label: "Cancel: keep my data", url: `${url}/recover/reset#cancel.${id}.${linkToken("cancel", id)}` });
const finishUrl = (url: string, id: string) => `${url}/recover/reset#${id}.${linkToken("finish", id)}`;

function ownersToTell(u: UserRow) {
  return all<{ email: string }>("SELECT email FROM users WHERE account_id = ? AND id != ? AND role IN ('owner','admin') AND state = 'active' AND kind = 'person'", u.account_id, u.id);
}

/** Step 3: the person types the phrase; the clock starts. */
export function confirmReset(req: Request, resetId: string, token: unknown, phrase: unknown): ResetStatus {
  assertEnabled();
  const r = checkToken("finish", resetId, token);
  const u = assertAllowed(r);
  if (r.state !== "verified") return statusOf(r);
  requirePhrase(phrase);
  const now = Date.now();
  const readyAt = now + resetDelayHours() * 3600_000;
  const url = appUrl(req);
  run("UPDATE account_resets SET state = 'waiting', ready_at = ?, reminded_at = ?, url = ?, expires_at = ? WHERE id = ?", readyAt, now, url, readyAt + FINISH_WINDOW_MS, r.id);
  logActivity(req, u.account_id, u.id, "account_reset.scheduled", { type: "user", id: u.id }, { readyAt });
  const plan = resetPlan(u);
  const ip = clientIp(req);
  void sendMail({
    to: u.email,
    subject: `Your OpenPassword data will be erased after ${when(readyAt)}`,
    title: "Your account is set to be erased",
    paragraphs: [
      `Someone${ip ? ` (IP ${ip})` : ""} asked to erase your OpenPassword data and start over. After ${when(readyAt)} this would permanently erase ${lossLines(plan)}. Nobody can bring them back.`,
      "If this wasn't you, or you found another way in, stop it now: use the button below, or simply sign in to OpenPassword.",
      `If you do want to start over, open this link after ${when(readyAt)}: ${finishUrl(url, r.id)}`,
    ],
    action: cancelAction(url, r.id),
  });
  for (const o of ownersToTell(u)) {
    void sendMail({ to: o.email, subject: `${u.name} asked to start over`, title: "A member asked to erase their data", paragraphs: [`${u.name} (${u.email}) asked to erase their Personal vault and start over after ${when(readyAt)}. If you weren't expecting this, check with them. If you can recover their account from the admin console, nothing has to be erased.`] });
  }
  return statusOf(one<ResetRow>("SELECT * FROM account_resets WHERE id = ?", r.id)!);
}

function requirePhrase(phrase: unknown) {
  if (String(phrase ?? "").trim().toLowerCase() !== RESET_PHRASE) throw new HttpError(400, "phrase", `Type “${RESET_PHRASE}” to confirm.`);
}

// ───────────────────────────── cancelling ─────────────────────────────

/** A waiting request for this person, if any. */
export const pendingReset = (userId: string) => one<ResetRow>("SELECT * FROM account_resets WHERE user_id = ? AND state = 'waiting' AND expires_at > ?", userId, Date.now());

function cancel(req: Request, u: UserRow, via: "link" | "device" | "signin", device?: string): boolean {
  const open = pendingReset(u.id);
  const now = Date.now();
  // codes and unfinished requests die quietly; only a scheduled one is worth telling anyone about
  run("DELETE FROM account_resets WHERE user_id = ? AND state IN ('email','verified')", u.id);
  if (!open) return false;
  run("UPDATE account_resets SET state = 'cancelled', cancelled_at = ? WHERE user_id = ? AND state = 'waiting'", now, u.id);
  logActivity(req, u.account_id, u.id, "account_reset.cancelled", { type: "user", id: u.id }, { via, ...(device ? { device } : {}) });
  const how = via === "link" ? "with the link in an email" : via === "signin" ? `by signing in on ${device}` : "from a signed-in device";
  void sendMail({
    to: u.email,
    subject: "Your OpenPassword data won't be erased",
    title: "Request to start over cancelled",
    paragraphs: [`The request to erase your data was cancelled ${how}. Nothing was erased.`, "If you didn't ask to start over, someone else can read your email: change your email password."],
  });
  return true;
}

/** Any full sign-in shows the person still has a way in: called from completeSignin. */
export function cancelResetOnSignin(req: Request, user: UserRow, device: string) {
  cancel(req, user, "signin", device);
}

export function cancelResetFromDevice(req: Request, user: UserRow): boolean {
  return cancel(req, user, "device", deviceLabel(req));
}

export function cancelResetByLink(req: Request, resetId: string, token: unknown) {
  throttle(`reset-status:${clientIp(req)}`, 120, 3600_000);
  const r = checkToken("cancel", resetId, token);
  cancel(req, userById(r.user_id)!, "link");
}

// ───────────────────────────── erasing ─────────────────────────────

export interface ResetCompletion {
  resetId?: unknown;
  token?: unknown;
  phrase?: unknown;
  salt: string;
  iterations: number;
  verifier: string;
  keyset: Keyset;
  vault?: { id: string; encAttrs: EncBlob; encVaultKey: string; recoveryEncVaultKey?: string | null };
  deviceName?: string;
}

/** Step 4, after the wait: erase the person's data, install their new keys, and sign them in. */
export function completeReset(req: Request, b: ResetCompletion): Response {
  throttle(`reset:${clientIp(req)}`, 30, 3600_000);
  const r = checkToken("finish", String(b.resetId ?? ""), b.token);
  // the operator's link works even where self-service is turned off
  if (!r.operator) assertEnabled();
  const u = assertAllowed(r);
  if (r.state !== "waiting" || r.ready_at === null) throw new HttpError(409, "state", msg("Confirm the request first."));
  if (r.ready_at > Date.now()) throw new HttpError(403, "too_early", `You can start over after ${when(r.ready_at)}.`, { extra: { readyAt: r.ready_at } });
  requirePhrase(b.phrase);
  validateSrpSetup(b);
  const keyset = validateKeyset(b.keyset);
  const vault = b.vault;
  if (u.role !== "guest" && (!vault?.id || !vault.encAttrs?.ct || !isWrappedKey(vault.encVaultKey) || (vault.recoveryEncVaultKey != null && !isWrappedKey(vault.recoveryEncVaultKey)))) throw new HttpError(400, "invalid", "Invalid vault");

  const account = accountById(u.account_id)!;
  const sole = otherUsers(u) === 0;
  const vaults = erasedVaults(u);
  const plan = resetPlan(u);
  const files = vaults.flatMap((v) => all<{ id: string }>("SELECT id FROM files WHERE vault_id = ?", v)).map((f) => f.id);
  const demote = (u.role === "owner" || u.role === "admin") && !sole && otherActive(u, "'owner'") > 0;
  const role = demote ? "member" : u.role;
  // In a shared account an owner or administrator confirms them again before anything shared comes back.
  const state = !sole && account.type !== "individual" && otherActive(u, "'owner','admin'") > 0 ? "invited" : "active";
  const contactsAffected = all<{ email: string }>(
    `SELECT DISTINCT s.email FROM emergency_grants g JOIN users s ON s.id = CASE WHEN g.grantor_id = ? THEN g.contact_id ELSE g.grantor_id END
      WHERE g.grantor_id = ? OR g.contact_id = ?`,
    u.id, u.id, u.id,
  );
  const now = Date.now();
  tx(() => {
    run("UPDATE account_resets SET state = 'done' WHERE id = ?", r.id);
    for (const v of vaults) {
      run("DELETE FROM items WHERE vault_id = ?", v);
      run("DELETE FROM files WHERE vault_id = ?", v);
      run("DELETE FROM shares WHERE vault_id = ?", v);
      run("DELETE FROM vaults WHERE id = ?", v);
    }
    for (const table of ["vault_access", "group_keys", "recovery_keys", "devices", "collections", "recovery_codes", "recovery_code_attempts", "pending_memberships", "mfa_challenges", "duo_transactions"]) {
      run(`DELETE FROM ${table} WHERE user_id = ?`, u.id);
    }
    run("DELETE FROM shares WHERE created_by = ?", u.id);
    run("DELETE FROM emergency_grants WHERE grantor_id = ? OR contact_id = ?", u.id, u.id);
    run("DELETE FROM group_members WHERE user_id = ? AND group_id IN (SELECT id FROM groups_ WHERE builtin = 0)", u.id);
    resetMfa(u.id);
    removeAllPasskeys(u.id);
    if (sole) {
      // nobody holds the old group or recovery keys any more
      run("DELETE FROM group_keys WHERE group_id IN (SELECT id FROM groups_ WHERE account_id = ?)", u.account_id);
      run("UPDATE groups_ SET public_key = NULL, enc_private_key = NULL WHERE account_id = ?", u.account_id);
      run("UPDATE accounts SET recovery_public_key = NULL, recovery_enc_private_key = NULL WHERE id = ?", u.account_id);
      run("UPDATE event_tokens SET revoked_at = ? WHERE account_id = ? AND revoked_at IS NULL", now, u.account_id);
      run("DELETE FROM shares WHERE account_id = ?", u.account_id);
    }
    run(
      `UPDATE users SET salt = ?, iterations = ?, srp_verifier = ?, keyset = ?, role = ?, state = ?, auth_method = 'password', travel_mode = 0, travel_managed = 0,
              recovery_enc_sym_key = NULL, recovery_token_hash = NULL, recovery_started_at = NULL WHERE id = ?`,
      b.salt, b.iterations, b.verifier.toLowerCase(), JSON.stringify(keyset), role, state, u.id,
    );
    syncBuiltinRoleGroups(u.account_id, u.id, role);
    if (u.role !== "guest" && vault) {
      if (one("SELECT 1 FROM vaults WHERE id = ?", vault.id)) throw new HttpError(400, "invalid", "Invalid vault");
      run("INSERT INTO vaults (id, account_id, type, enc_attrs, created_by, created_at, updated_at) VALUES (?,?,'personal',?,?,?,?)", vault.id, u.account_id, JSON.stringify(vault.encAttrs), u.id, now, now);
      run("INSERT INTO vault_access (vault_id, user_id, enc_vault_key, permission, permissions, granted_at) VALUES (?,?,?,'manage',4095,?)", vault.id, u.id, vault.encVaultKey, now);
    }
    endSessions("user_id = ?", [u.id], "recovered", true);
    rotateCredentialStamp(u.id, "recovery");
  });
  removeBlobs(files);
  logActivity(req, u.account_id, u.id, "account_reset.completed", { type: "user", id: u.id }, { wholeAccount: sole, vaults: plan.vaults, items: plan.items, operator: !!r.operator });
  void sendMail({
    to: u.email,
    subject: "Your OpenPassword data was erased and your account set up again",
    title: "Started over",
    paragraphs: [`Your old data (${lossLines(plan)}) was permanently erased, and your account now has a new password and Secret Key.`, "If you didn't do this, tell the person who runs this server, and change your email password."],
  });
  for (const o of ownersToTell(u)) {
    void sendMail({
      to: o.email,
      subject: `${u.name} started over`,
      title: state === "invited" ? "Confirm them again" : "A member started over",
      paragraphs: [`${u.name} (${u.email}) erased their Personal vault and set up their account again.${state === "invited" ? " Confirm them in the admin console (People) to give back access to shared vaults." : ""}`],
      action: { label: "Open People", url: `${appUrl(req)}/admin/people` },
    });
  }
  for (const c of contactsAffected) {
    void sendMail({ to: c.email, subject: `Emergency access with ${u.name} has ended`, title: "Emergency access ended", paragraphs: [`${u.name} started their account over, so emergency access between you has been removed. Set it up again if you still want it.`] });
  }
  return completeSignin(req, userById(u.id)!, deviceLabel(req, b.deviceName));
}

// ───────────────────────────── reminders ─────────────────────────────

/** Hourly: a daily reminder while a reset is waiting, so nobody can miss it. */
export function sweepResets(now = Date.now()) {
  for (const r of all<ResetRow>("SELECT * FROM account_resets WHERE state = 'waiting' AND expires_at > ? AND (reminded_at IS NULL OR reminded_at <= ?)", now, now - 864e5)) {
    const u = userById(r.user_id)!;
    const url = process.env.PUBLIC_URL?.replace(/\/$/, "") || r.url || "";
    // conditional on the value just read, so a reminder another sweep sent meanwhile isn't sent again
    if (!Number(run("UPDATE account_resets SET reminded_at = ? WHERE id = ? AND reminded_at IS NOT DISTINCT FROM ?", now, r.id, r.reminded_at).changes)) continue;
    const ready = r.ready_at! <= now;
    void sendMail({
      to: u.email,
      subject: ready ? "You can now start over on OpenPassword" : `Reminder: your OpenPassword data will be erased after ${when(r.ready_at!)}`,
      title: ready ? "The waiting period is over" : "Your account is set to be erased",
      paragraphs: [
        ready ? `Nothing is erased until you open this link and confirm: ${finishUrl(url, r.id)}` : `After ${when(r.ready_at!)} your data can be erased. To stop it, use the button below or sign in to OpenPassword.`,
      ],
      action: cancelAction(url, r.id),
    });
  }
}
