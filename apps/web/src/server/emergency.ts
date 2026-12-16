import "server-only";
import crypto from "node:crypto";
import type { EncBlob, Keyset } from "@openpassword/core";
import {
  MAX_CONTACTS,
  MAX_WAIT_HOURS,
  MIN_WAIT_HOURS,
  canonicalKey,
  type EmergencyAccess,
  type EmergencyData,
  type EmergencyGrantInfo,
  type EmergencyList,
  type EmergencyState,
} from "@/lib/recovery-types";
import { isProvisioner, normalizeEmail, requireProof, throttle, validateSrpSetup, type Ctx } from "./auth";
import { replaceCredentials, type NewCredentials } from "./credentials";
import { all, one, run, tx } from "./db";
import { duoRequired } from "./duo";
import { HttpError, accountById, appUrl, logActivity, newId, policiesOf, serverSecret, sha256hex, userById, type UserRow } from "./http";
import { sendMail } from "./mail";
import { resetMfa } from "./mfa";
import { removeAllPasskeys } from "./passkeys";
import { refuseInTravelMode } from "./travel";
import { needWrappedKey } from "./keys";
import { msg } from "@openpassword/core";

/**
 * Emergency access (docs/account-security.md). The grantor's device wraps their account key to the contact's public
 * key; the server only stores that blob, and only hands it out after a request has waited out the grantor's waiting
 * period without being rejected (or was approved). Every step is emailed.
 */

export interface GrantRow {
  id: string;
  grantor_id: string;
  contact_id: string | null;
  contact_email: string;
  access: EmergencyAccess;
  wait_hours: number;
  enc_key: string | null;
  contact_key: string | null;
  grantor_key: string | null;
  state: EmergencyState;
  requested_at: number | null;
  available_at: number | null;
  rejected_at: number | null;
  reminded_at: number | null;
  notified_at: number | null;
  released_at: number | null;
  url: string | null;
  created_at: number;
  updated_at: number;
}

const REJECT_COOLDOWN_MS = 24 * 3600_000;
/** A grantor in Travel Mode who has been away this long no longer blocks a take-over. */
const TRAVEL_SILENCE_MS = 30 * 864e5;

export const when = (t: number) => new Date(t).toUTCString().replace(/:\d\d GMT$/, " UTC");
const waitText = (h: number) => (h % 24 === 0 ? `${h / 24} day${h === 24 ? "" : "s"}` : `${h} hours`);
const accessText = (a: EmergencyAccess) => (a === "takeover" ? "take over the account" : "view the items");
const keyFingerprint = (u: UserRow) => sha256hex(canonicalKey((JSON.parse(u.keyset) as Keyset).publicKey));

const others = (u: UserRow) => one<{ n: number }>("SELECT COUNT(*) n FROM users WHERE account_id = ? AND id != ? AND kind = 'person'", u.account_id, u.id)!.n;

/** Why this person can't be a grantor at all, or null. */
function grantorProblem(u: UserRow): string | null {
  if (u.kind !== "person" || isProvisioner(u) || u.role === "guest") return "Emergency access isn't available for this kind of account.";
  if (!policiesOf(u.account_id).emergencyAccess) return "Your administrator has turned off emergency access.";
  return null;
}

/**
 * The highest access `grantor` may give a contact inside or outside their account. Business accounts: team members
 * only, and only to view (a take-over would hand over company vaults without an administrator). Family accounts:
 * someone outside the family can only view, so the family's shared vaults never go to an outsider.
 */
export function maxAccess(grantor: UserRow, sameAccount: boolean): EmergencyAccess | null {
  const account = accountById(grantor.account_id)!;
  if (account.type === "business") return sameAccount ? "view" : null;
  // Single sign-on accounts have no password to replace, and a contact can't pass the grantor's Duo prompt.
  if (grantor.auth_method === "sso" || duoRequired(grantor)) return "view";
  return sameAccount || others(grantor) === 0 ? "takeover" : "view";
}

/** Why an existing grant can't be used right now, or null. Re-checked at every step, not just when it was set up. */
function blocked(g: GrantRow, grantor: UserRow, contact: UserRow): string | null {
  const p = grantorProblem(grantor);
  if (p) return p;
  if (grantor.state !== "active") return `${grantor.name}'s account is suspended or being recovered.`;
  if (contact.state !== "active" || contact.kind !== "person") return "The contact's account isn't active.";
  const max = maxAccess(grantor, contact.account_id === grantor.account_id);
  if (!max || (g.access === "takeover" && max !== "takeover")) return "This isn't allowed for these two accounts any more. Set it up again.";
  return null;
}

const isStale = (g: GrantRow, grantor: UserRow, contact: UserRow) => !!g.enc_key && (g.grantor_key !== keyFingerprint(grantor) || g.contact_key !== keyFingerprint(contact));
const isAvailable = (g: GrantRow) => g.state === "approved" || (g.state === "requested" && g.available_at !== null && g.available_at <= Date.now());

function info(g: GrantRow, side: "grantor" | "contact"): EmergencyGrantInfo {
  const grantor = userById(g.grantor_id)!;
  const contact = g.contact_id ? userById(g.contact_id) : undefined;
  const other = side === "grantor" ? contact : grantor;
  return {
    id: g.id,
    // Until someone accepts, the grantor sees only the address they typed: nothing tells them whether it has an account.
    person: { name: other?.name ?? null, email: side === "grantor" ? g.contact_email : grantor.email },
    access: g.access,
    waitHours: g.wait_hours,
    state: g.state,
    requestedAt: g.requested_at,
    availableAt: g.available_at,
    available: isAvailable(g),
    stale: !!contact && isStale(g, grantor, contact),
    blocked: contact ? blocked(g, grantor, contact) : grantorProblem(grantor),
    publicKey: other ? (JSON.parse(other.keyset) as Keyset).publicKey : null,
  };
}

/** Grants where this person is (or was invited to be) the contact. */
const incoming = (u: UserRow) =>
  u.kind === "person"
    ? all<GrantRow>("SELECT * FROM emergency_grants WHERE contact_id = ? OR (contact_id IS NULL AND contact_email = ? AND grantor_id != ?) ORDER BY created_at", u.id, u.email, u.id)
    : [];

export const contactsOf = (userId: string) => all<GrantRow>("SELECT * FROM emergency_grants WHERE grantor_id = ? ORDER BY created_at", userId);

/** Contacts who could actually get in: confirmed, and with keys that still match. */
export function readyContacts(u: UserRow): number {
  return contactsOf(u.id).filter((g) => {
    const c = g.contact_id ? userById(g.contact_id) : undefined;
    return g.enc_key && c && !isStale(g, u, c) && !blocked(g, u, c);
  }).length;
}

export function listEmergency(u: UserRow): EmergencyList {
  const problem = grantorProblem(u);
  return {
    enabled: !problem,
    maxAccess: { inside: maxAccess(u, true) ?? "view", outside: maxAccess(u, false) },
    contacts: contactsOf(u.id).map((g) => info(g, "grantor")),
    grantors: incoming(u).map((g) => info(g, "contact")),
  };
}

/** Requests for this person's account that they can still answer. */
export function openRequests(u: UserRow) {
  return contactsOf(u.id)
    .filter((g) => g.state === "requested" || g.state === "approved")
    .map((g) => ({ id: g.id, name: (g.contact_id && userById(g.contact_id)?.name) || null, email: g.contact_email, access: g.access, availableAt: g.available_at! }));
}

const settingsAction = (url: string) => ({ label: "Open OpenPassword", url: `${url}/app` });
const rejectToken = (g: Pick<GrantRow, "id" | "requested_at">) => crypto.createHmac("sha256", serverSecret()).update(`emergency-reject:${g.id}:${g.requested_at}`).digest("base64url");
const rejectAction = (url: string, g: Pick<GrantRow, "id" | "requested_at">) => ({ label: "Reject this request", url: `${url}/recover/emergency#${g.id}.${rejectToken(g)}` });

// ───────────────────────────── setting up ─────────────────────────────

export function invite(req: Request, c: Ctx, b: { email?: unknown; access?: unknown; waitHours?: unknown }): EmergencyGrantInfo {
  const u = c.user;
  const problem = grantorProblem(u);
  if (problem) throw new HttpError(403, "emergency_disabled", problem);
  refuseInTravelMode(u, "Turn off Travel Mode before adding an emergency contact.");
  const email = normalizeEmail(b.email);
  if (email === u.email) throw new HttpError(400, "invalid", msg("Choose someone other than yourself."));
  const access: EmergencyAccess = b.access === "takeover" ? "takeover" : "view";
  const wait = Number(b.waitHours);
  if (!Number.isInteger(wait) || wait < MIN_WAIT_HOURS || wait > MAX_WAIT_HOURS) throw new HttpError(400, "invalid", msg("Choose a waiting period between 1 and 90 days."));
  // Only the person's own account is consulted, which they can already list: inviting reveals nothing about others.
  const inside = !!one("SELECT 1 FROM users WHERE email = ? AND account_id = ? AND kind = 'person'", email, u.account_id);
  const max = maxAccess(u, inside);
  if (!max) throw new HttpError(403, "outside_account", msg("In a team account, your emergency contact must be someone in your team."));
  if (access === "takeover" && max !== "takeover") {
    throw new HttpError(403, "takeover_not_allowed", msg("Taking over the account isn't allowed for this contact. They can be given view access."));
  }
  if (contactsOf(u.id).length >= MAX_CONTACTS) throw new HttpError(409, "too_many", `You can have up to ${MAX_CONTACTS} emergency contacts.`);
  if (one("SELECT 1 FROM emergency_grants WHERE grantor_id = ? AND contact_email = ?", u.id, email)) throw new HttpError(409, "exists", msg("That person is already one of your emergency contacts."));
  throttle(`emergency-invite:${u.id}`, 10, 3600_000);
  const now = Date.now();
  const id = newId();
  run("INSERT INTO emergency_grants (id, grantor_id, contact_email, access, wait_hours, state, url, created_at, updated_at) VALUES (?,?,?,?,?,'invited',?,?,?)", id, u.id, email, access, wait, appUrl(req), now, now);
  logActivity(req, u.account_id, u.id, "emergency.invite", { type: "user", id: u.id }, { contact: email, access, waitHours: wait });
  void sendMail({
    to: email,
    subject: `${u.name} wants you as their emergency contact on OpenPassword`,
    title: "Emergency contact invitation",
    paragraphs: [
      `${u.name} (${u.email}) asked you to be their emergency contact: if something happens to them, you could ask to ${accessText(access)}. They have ${waitText(wait)} to reject each request.`,
      "To accept, sign in to OpenPassword on this server (with an account for this email address) and open Settings → Recovery.",
    ],
    action: settingsAction(appUrl(req)),
  });
  void sendMail({
    to: u.email,
    subject: "You added an emergency contact",
    title: "Emergency contact added",
    paragraphs: [`You invited ${email} to be your emergency contact (${accessText(access)} after ${waitText(wait)}). If you didn't, remove them in Settings → Recovery and change your account password.`],
    action: settingsAction(appUrl(req)),
  });
  return info(one<GrantRow>("SELECT * FROM emergency_grants WHERE id = ?", id)!, "grantor");
}

function asContact(c: Ctx, id: string): { g: GrantRow; grantor: UserRow } {
  const g = incoming(c.user).find((r) => r.id === id);
  if (!g) throw new HttpError(404, "not_found", msg("Emergency access not found."));
  return { g, grantor: userById(g.grantor_id)! };
}

function asGrantor(c: Ctx, id: string): GrantRow {
  const g = one<GrantRow>("SELECT * FROM emergency_grants WHERE id = ? AND grantor_id = ?", id, c.user.id);
  if (!g) throw new HttpError(404, "not_found", msg("Emergency contact not found."));
  return g;
}

export function accept(req: Request, c: Ctx, id: string): EmergencyGrantInfo {
  const { g, grantor } = asContact(c, id);
  if (g.state !== "invited") throw new HttpError(409, "state", msg("This invitation was already answered."));
  const why = blocked(g, grantor, c.user);
  if (why) throw new HttpError(403, "not_allowed", why);
  run("UPDATE emergency_grants SET contact_id = ?, state = 'accepted', updated_at = ? WHERE id = ?", c.user.id, Date.now(), g.id);
  logActivity(req, grantor.account_id, grantor.id, "emergency.accept", { type: "user", id: grantor.id }, { contact: c.user.email });
  void sendMail({
    to: grantor.email,
    subject: `Confirm ${c.user.name} as your emergency contact`,
    title: "Invitation accepted",
    paragraphs: [`${c.user.name} (${c.user.email}) accepted your invitation. It takes effect only after you confirm them in Settings → Recovery.`],
    action: settingsAction(appUrl(req)),
  });
  return info(one<GrantRow>("SELECT * FROM emergency_grants WHERE id = ?", g.id)!, "contact");
}

/** A fresh proof that it's really the grantor: their password (SRP), or for SSO a sign-in from the last 10 minutes. */
async function proveGrantor(c: Ctx, proof: unknown) {
  if (c.user.auth_method === "sso") {
    const s = one<{ created_at: number }>("SELECT created_at FROM sessions WHERE id = ?", c.sessionId);
    if (!s || Date.now() - s.created_at > 10 * 60_000) throw new HttpError(401, "reauth_required", msg("Sign out, sign in again with single sign-on, and try again."));
    return;
  }
  await requireProof(c.user, proof as Parameters<typeof requireProof>[1]);
}

/** The grantor hands over the wrapped key, after checking the contact's key code with them. */
export async function confirm(req: Request, c: Ctx, id: string, b: { proof?: unknown; encKey?: unknown; contactKey?: unknown }): Promise<EmergencyGrantInfo> {
  const g = asGrantor(c, id);
  refuseInTravelMode(c.user, "Turn off Travel Mode before confirming an emergency contact.");
  if (g.state === "invited" || !g.contact_id) throw new HttpError(409, "state", msg("They haven't accepted yet."));
  const contact = userById(g.contact_id)!;
  const why = blocked(g, c.user, contact);
  if (why) throw new HttpError(403, "not_allowed", why);
  if (g.state !== "accepted" && !isStale(g, c.user, contact)) throw new HttpError(409, "state", msg("This contact is already confirmed."));
  await proveGrantor(c, b.proof);
  const encKey = typeof b.encKey === "string" ? b.encKey : "";
  needWrappedKey(encKey, "Invalid wrapped account key");
  // the key was wrapped to the public key the grantor was shown, not to one that changed in the meantime
  if (b.contactKey !== keyFingerprint(contact)) throw new HttpError(409, "key_changed", msg("Their keys changed. Check the code with them again."));
  run(
    "UPDATE emergency_grants SET enc_key = ?, contact_key = ?, grantor_key = ?, state = 'active', requested_at = NULL, available_at = NULL, updated_at = ? WHERE id = ?",
    encKey, keyFingerprint(contact), keyFingerprint(c.user), Date.now(), g.id,
  );
  logActivity(req, c.user.account_id, c.user.id, "emergency.confirm", { type: "user", id: c.user.id }, { contact: contact.email, access: g.access });
  void sendMail({
    to: contact.email,
    subject: `You're now ${c.user.name}'s emergency contact`,
    title: "Emergency contact confirmed",
    paragraphs: [`If you need it, ask for access in Settings → Recovery. ${c.user.name} then has ${waitText(g.wait_hours)} to reject the request.`],
    action: settingsAction(appUrl(req)),
  });
  return info(one<GrantRow>("SELECT * FROM emergency_grants WHERE id = ?", g.id)!, "grantor");
}

/** Either side ends it: the grantor revokes, or the contact declines or steps down. */
export function remove(req: Request, c: Ctx, id: string) {
  const own = one<GrantRow>("SELECT * FROM emergency_grants WHERE id = ? AND grantor_id = ?", id, c.user.id);
  const g = own ?? asContact(c, id).g;
  const grantor = userById(g.grantor_id)!;
  run("DELETE FROM emergency_grants WHERE id = ?", g.id);
  logActivity(req, grantor.account_id, c.user.id, own ? "emergency.revoke" : "emergency.decline", { type: "user", id: grantor.id }, { contact: g.contact_email });
  const to = own ? g.contact_email : grantor.email;
  void sendMail({
    to,
    subject: own ? `You're no longer ${grantor.name}'s emergency contact` : `${c.user.name} is no longer your emergency contact`,
    title: "Emergency access removed",
    paragraphs: [
      own
        ? `${grantor.name} removed you as their emergency contact.`
        : `${c.user.name} (${c.user.email}) declined or stepped down as your emergency contact. Choose someone else in Settings → Recovery.`,
    ],
  });
}

// ───────────────────────────── requesting and answering ─────────────────────────────

export function request(req: Request, c: Ctx, id: string): EmergencyGrantInfo {
  const { g, grantor } = asContact(c, id);
  throttle(`emergency-request:${c.user.id}`, 10, 3600_000);
  if (g.state !== "active") throw new HttpError(409, "state", g.state === "requested" || g.state === "approved" ? msg("You already asked for access.") : msg("This isn't confirmed yet."));
  const why = blocked(g, grantor, c.user);
  if (why) throw new HttpError(403, "not_allowed", why);
  if (isStale(g, grantor, c.user)) throw new HttpError(409, "stale", `Keys changed since this was set up, so it can't be used until ${grantor.name} confirms you again.`);
  const now = Date.now();
  if (g.rejected_at && now - g.rejected_at < REJECT_COOLDOWN_MS) {
    throw new HttpError(409, "recently_rejected", `Your last request was rejected. You can ask again after ${when(g.rejected_at + REJECT_COOLDOWN_MS)}.`, { extra: { until: g.rejected_at + REJECT_COOLDOWN_MS } });
  }
  const availableAt = now + g.wait_hours * 3600_000;
  const url = appUrl(req);
  run("UPDATE emergency_grants SET state = 'requested', requested_at = ?, available_at = ?, reminded_at = NULL, notified_at = NULL, released_at = NULL, url = ?, updated_at = ? WHERE id = ?", now, availableAt, url, now, g.id);
  logActivity(req, grantor.account_id, grantor.id, "emergency.request", { type: "user", id: grantor.id }, { contact: c.user.email, access: g.access, availableAt });
  void sendMail({
    to: grantor.email,
    subject: `${c.user.name} asked for emergency access to your account`,
    title: "Emergency access requested",
    paragraphs: [
      `${c.user.name} (${c.user.email}) asked to ${accessText(g.access)}.`,
      `If you do nothing, they get access on ${when(availableAt)}. If that isn't what you want, reject the request now: with the button below, or in Settings → Recovery.`,
    ],
    action: rejectAction(url, { id: g.id, requested_at: now }),
  });
  return info(one<GrantRow>("SELECT * FROM emergency_grants WHERE id = ?", g.id)!, "contact");
}

/** The contact withdraws their own request. */
export function withdraw(req: Request, c: Ctx, id: string): EmergencyGrantInfo {
  const { g, grantor } = asContact(c, id);
  if (g.state !== "requested" && g.state !== "approved") throw new HttpError(409, "state", msg("There's no request to cancel."));
  run("UPDATE emergency_grants SET state = 'active', requested_at = NULL, available_at = NULL, updated_at = ? WHERE id = ?", Date.now(), g.id);
  logActivity(req, grantor.account_id, grantor.id, "emergency.withdraw", { type: "user", id: grantor.id }, { contact: c.user.email });
  void sendMail({ to: grantor.email, subject: "An emergency access request was cancelled", title: "Request cancelled", paragraphs: [`${c.user.name} cancelled their request for access to your account.`] });
  return info(one<GrantRow>("SELECT * FROM emergency_grants WHERE id = ?", g.id)!, "contact");
}

export async function approve(req: Request, c: Ctx, id: string, b: { proof?: unknown }): Promise<EmergencyGrantInfo> {
  const g = asGrantor(c, id);
  refuseInTravelMode(c.user, "Turn off Travel Mode before approving emergency access.");
  if (g.state !== "requested") throw new HttpError(409, "state", msg("There's no request waiting."));
  const contact = userById(g.contact_id!)!;
  const why = blocked(g, c.user, contact);
  if (why) throw new HttpError(403, "not_allowed", why);
  await proveGrantor(c, b.proof);
  const now = Date.now();
  run("UPDATE emergency_grants SET state = 'approved', available_at = ?, updated_at = ? WHERE id = ? AND state = 'requested'", now, now, g.id);
  logActivity(req, c.user.account_id, c.user.id, "emergency.approve", { type: "user", id: c.user.id }, { contact: contact.email });
  void sendMail({ to: contact.email, subject: `${c.user.name} approved your emergency access`, title: "Access approved", paragraphs: ["You can open it now in Settings → Recovery."], action: settingsAction(appUrl(req)) });
  return info(one<GrantRow>("SELECT * FROM emergency_grants WHERE id = ?", g.id)!, "grantor");
}

function rejectGrant(req: Request, g: GrantRow, via: "app" | "email") {
  const grantor = userById(g.grantor_id)!;
  const now = Date.now();
  run("UPDATE emergency_grants SET state = 'active', requested_at = NULL, available_at = NULL, rejected_at = ?, updated_at = ? WHERE id = ?", now, now, g.id);
  logActivity(req, grantor.account_id, grantor.id, "emergency.reject", { type: "user", id: grantor.id }, { contact: g.contact_email, via });
  void sendMail({ to: g.contact_email, subject: `${grantor.name} rejected your emergency access request`, title: "Request rejected", paragraphs: [`${grantor.name} rejected your request for access to their account.`] });
}

export function reject(req: Request, c: Ctx, id: string): EmergencyGrantInfo {
  const g = asGrantor(c, id);
  if (g.state !== "requested" && g.state !== "approved") throw new HttpError(409, "state", msg("There's no request to reject."));
  rejectGrant(req, g, "app");
  return info(one<GrantRow>("SELECT * FROM emergency_grants WHERE id = ?", g.id)!, "grantor");
}

/** The link in the request email, for a grantor who can't sign in. Rejecting can only ever protect them. */
export function rejectByToken(req: Request, id: string, token: string) {
  const g = one<GrantRow>("SELECT * FROM emergency_grants WHERE id = ?", id);
  const a = Buffer.from(token);
  const b = Buffer.from(g?.requested_at ? rejectToken(g) : "");
  if (!g || !g.requested_at || a.length !== b.length || !crypto.timingSafeEqual(a, b)) throw new HttpError(404, "not_found", msg("This link is no longer valid. The request may already have been rejected or cancelled."));
  rejectGrant(req, g, "email");
}

// ───────────────────────────── release ─────────────────────────────

/** Every condition for handing out the grantor's key, checked at the moment it's asked for. */
function releasable(c: Ctx, id: string): { g: GrantRow; grantor: UserRow } {
  const { g, grantor } = asContact(c, id);
  if (g.contact_id !== c.user.id || !g.enc_key || (g.state !== "requested" && g.state !== "approved")) throw new HttpError(403, "not_requested", msg("Ask for access first."));
  if (!isAvailable(g)) throw new HttpError(403, "too_early", `Access isn't available until ${when(g.available_at!)}.`, { extra: { availableAt: g.available_at } });
  const why = blocked(g, grantor, c.user);
  if (why) throw new HttpError(403, "not_allowed", why);
  if (isStale(g, grantor, c.user)) throw new HttpError(409, "stale", msg("Keys changed since this was set up, so it can't be used any more."));
  return { g, grantor };
}

/** Vaults that are only the grantor's: everything in a one-person account, otherwise their Personal vault. */
function releasedVaults(grantor: UserRow) {
  const account = accountById(grantor.account_id)!;
  const onlyMine = account.type === "individual" && others(grantor) === 0;
  return all<{ id: string; type: string; enc_attrs: string; enc_vault_key: string }>(
    `SELECT v.id, v.type, v.enc_attrs, a.enc_vault_key FROM vaults v JOIN vault_access a ON a.vault_id = v.id AND a.user_id = ?
      WHERE v.account_id = ? ${onlyMine ? "" : "AND v.type = 'personal' AND v.created_by = a.user_id"} ${grantor.travel_mode ? "AND v.travel_safe = 1" : ""}`,
    grantor.id,
    grantor.account_id,
  );
}

function noteRelease(req: Request, g: GrantRow, grantor: UserRow, contact: UserRow) {
  if (g.released_at) return;
  run("UPDATE emergency_grants SET released_at = ? WHERE id = ?", Date.now(), g.id);
  logActivity(req, grantor.account_id, grantor.id, "emergency.access", { type: "user", id: grantor.id }, { contact: contact.email, access: g.access });
  void sendMail({
    to: grantor.email,
    subject: `${contact.name} opened your account with emergency access`,
    title: "Emergency access used",
    paragraphs: [
      `${contact.name} (${contact.email}) received the key to your account under emergency access (${accessText(g.access)}).`,
      "Removing them stops further access through this server. Anything they already saw or saved stays with them, so change important passwords if you didn't expect this.",
    ],
    action: settingsAction(appUrl(req)),
  });
}

export function release(req: Request, c: Ctx, id: string): EmergencyData {
  const { g, grantor } = releasable(c, id);
  throttle(`emergency-access:${c.user.id}`, 60, 3600_000);
  const vaults = releasedVaults(grantor);
  const marks = vaults.map(() => "?").join(",");
  const items = vaults.length
    ? all<{ id: string; vault_id: string; enc: string; state: string; version: number; updated_at: number }>(
        `SELECT id, vault_id, enc, state, version, updated_at FROM items WHERE deleted = 0 AND vault_id IN (${marks})`,
        ...vaults.map((v) => v.id),
      )
    : [];
  noteRelease(req, g, grantor, c.user);
  return {
    access: g.access,
    grantor: { id: grantor.id, name: grantor.name, email: grantor.email },
    encKey: g.enc_key!,
    keyset: JSON.parse(grantor.keyset) as Keyset,
    travelMode: !!grantor.travel_mode,
    vaults: vaults.map((v) => ({ id: v.id, type: v.type, encAttrs: JSON.parse(v.enc_attrs) as EncBlob, encVaultKey: v.enc_vault_key })),
    items: items.map((i) => ({ id: i.id, vaultId: i.vault_id, enc: JSON.parse(i.enc) as EncBlob, state: i.state, version: i.version, updatedAt: i.updated_at })),
  };
}

/** An attachment in one of the released vaults. */
export function releasedFile(c: Ctx, id: string, fileId: string): string {
  const { grantor } = releasable(c, id);
  const f = one<{ vault_id: string }>("SELECT vault_id FROM files WHERE id = ?", fileId);
  if (!f || !releasedVaults(grantor).some((v) => v.id === f.vault_id)) throw new HttpError(404, "not_found", msg("File not found"));
  return fileId;
}

/**
 * The contact sets a new password and Secret Key for the grantor's account (made on the contact's device). Two-factor,
 * passkeys and the recovery code are removed — the contact can't use them — and every session ends.
 */
export function takeover(req: Request, c: Ctx, id: string, m: NewCredentials) {
  const { g, grantor } = releasable(c, id);
  if (g.access !== "takeover") throw new HttpError(403, "view_only", msg("You were given view access only."));
  if (grantor.travel_mode) {
    const seen = Math.max(grantor.last_auth_at ?? 0, one<{ t: number | null }>("SELECT MAX(last_seen_at) t FROM sessions WHERE user_id = ?", grantor.id)!.t ?? 0);
    if (Date.now() - seen < TRAVEL_SILENCE_MS) throw new HttpError(409, "travel_mode", `${grantor.name} is in Travel Mode, so the account can't be taken over now. You can still view it.`);
  }
  validateSrpSetup(m);
  noteRelease(req, g, grantor, c.user);
  // People who chose the grantor as their contact chose that person, not whoever holds the account from now on.
  const trustedThem = all<{ email: string }>("SELECT DISTINCT u.email FROM emergency_grants e JOIN users u ON u.id = e.grantor_id WHERE e.contact_id = ?", grantor.id);
  // The password first (it has its own transaction): if anything below failed, the grant is still there to try again,
  // and nothing has been weakened without the new password being in place.
  replaceCredentials(grantor, m, "recovery", null);
  tx(() => {
    resetMfa(grantor.id);
    removeAllPasskeys(grantor.id);
    run("DELETE FROM recovery_codes WHERE user_id = ?", grantor.id);
    run("DELETE FROM recovery_code_attempts WHERE user_id = ?", grantor.id);
    run("DELETE FROM emergency_grants WHERE grantor_id = ? OR contact_id = ?", grantor.id, grantor.id);
    run("UPDATE account_resets SET state = 'cancelled', cancelled_at = ? WHERE user_id = ? AND state != 'done'", Date.now(), grantor.id);
  });
  logActivity(req, grantor.account_id, grantor.id, "emergency.takeover", { type: "user", id: grantor.id }, { contact: c.user.email });
  for (const t of trustedThem) {
    void sendMail({ to: t.email, subject: `${grantor.name} is no longer your emergency contact`, title: "Emergency contact removed", paragraphs: [`${grantor.name}'s account was taken over by their own emergency contact, so it was removed as yours. Choose someone in Settings → Recovery.`] });
  }
  const organisers =
    accountById(grantor.account_id)?.type === "family"
      ? all<{ email: string }>("SELECT email FROM users WHERE account_id = ? AND id != ? AND role IN ('owner','admin') AND state = 'active' AND kind = 'person'", grantor.account_id, grantor.id)
      : [];
  for (const to of [grantor.email, ...organisers.map((o) => o.email)]) {
    void sendMail({
      to,
      subject: `${grantor.name}'s OpenPassword account was taken over by their emergency contact`,
      title: "Account taken over",
      paragraphs: [
        `${c.user.name} (${c.user.email}), ${grantor.name}'s emergency contact, set a new account password and Secret Key. Every device was signed out, and two-factor authentication, passkeys and the recovery code were removed.`,
        "If this is wrong, contact the person who runs this server right away.",
      ],
    });
  }
}

// ───────────────────────────── reminders ─────────────────────────────

/** Hourly: a reminder halfway through the wait, and a notice when access becomes available. */
export function sweepEmergency(now = Date.now()) {
  for (const g of all<GrantRow>("SELECT * FROM emergency_grants WHERE state = 'requested' AND notified_at IS NULL")) {
    const grantor = userById(g.grantor_id)!;
    const contact = userById(g.contact_id!)!;
    if (blocked(g, grantor, contact) || isStale(g, grantor, contact)) continue;
    const url = process.env.PUBLIC_URL?.replace(/\/$/, "") || g.url || "";
    if (g.available_at! <= now) {
      // conditional, so a grant changed meanwhile (or claimed by another sweep) isn't announced twice
      if (!Number(run("UPDATE emergency_grants SET notified_at = ? WHERE id = ? AND notified_at IS NULL", now, g.id).changes)) continue;
      void sendMail({ to: g.contact_email, subject: "Your emergency access is ready", title: "Access available", paragraphs: [`The waiting period is over. You can open ${grantor.name}'s account in Settings → Recovery.`], action: settingsAction(url) });
      void sendMail({ to: grantor.email, subject: "Your emergency contact can now get into your account", title: "Waiting period over", paragraphs: [`${g.contact_email} can now open your account. You can still reject the request if they haven't yet.`], action: rejectAction(url, g) });
    } else if (!g.reminded_at && now >= (g.requested_at! + g.available_at!) / 2) {
      if (!Number(run("UPDATE emergency_grants SET reminded_at = ? WHERE id = ? AND reminded_at IS NULL", now, g.id).changes)) continue;
      void sendMail({ to: grantor.email, subject: "Reminder: emergency access to your account is pending", title: "Still waiting for your answer", paragraphs: [`${g.contact_email} gets access on ${when(g.available_at!)} unless you reject the request.`], action: rejectAction(url, g) });
    }
  }
}
