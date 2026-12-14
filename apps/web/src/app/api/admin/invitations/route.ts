import crypto from "node:crypto";
import type { InvitationInfo, UserRole } from "@openpassword/core";
import { normalizeEmail, requireAdmin } from "@/server/auth";
import { all, one, run } from "@/server/db";
import { HttpError, appUrl, body, json, logActivity, newId, route, sha256hex } from "@/server/http";
import { sendMail } from "@/server/mail";
import { msg } from "@openpassword/core";

export const GET = route(async (req) => {
  const { account } = requireAdmin(req);
  const rows = all<{ id: string; email: string; role: string; inviter: string | null; created_at: number; accepted_at: number | null }>(
    `SELECT i.id, i.email, i.role, i.created_at, i.accepted_at, u.name inviter FROM invitations i LEFT JOIN users u ON u.id = i.invited_by
      WHERE i.account_id = ? ORDER BY i.created_at DESC`,
    account.id,
  );
  return json(rows.map<InvitationInfo>((r) => ({ id: r.id, email: r.email, role: r.role as UserRole, invitedBy: r.inviter ?? "", createdAt: r.created_at, acceptedAt: r.accepted_at })));
});

/** Create an invitation link. (No email is sent: the link is shown to the admin to pass on.) */
export const POST = route(async (req) => {
  const { user, account } = requireAdmin(req);
  const b = await body<{ email: string; role: UserRole }>(req);
  const email = normalizeEmail(b.email);
  const role: UserRole = b.role === "admin" || b.role === "guest" ? b.role : b.role === "owner" && user.role === "owner" ? "owner" : "member";
  if (one("SELECT 1 FROM users WHERE email = ?", email)) throw new HttpError(409, "exists", msg("Someone with this email already has an account"));
  if (one("SELECT 1 FROM invitations WHERE account_id = ? AND email = ? AND accepted_at IS NULL", account.id, email)) {
    throw new HttpError(409, "exists", msg("This person has already been invited"));
  }
  const token = crypto.randomBytes(24).toString("base64url");
  const id = newId();
  const now = Date.now();
  run("INSERT INTO invitations (id, account_id, email, role, token_hash, invited_by, created_at) VALUES (?,?,?,?,?,?,?)", id, account.id, email, role, sha256hex(token), user.id, now);
  logActivity(req, account.id, user.id, "member.invite", { type: "invitation", id }, { email, role });
  const emailed = await sendMail({
    to: email,
    subject: `${user.name} invited you to join ${account.name} on OpenPassword`,
    title: `Join ${account.name}`,
    paragraphs: [`${user.name} invited you to join ${account.name}. Create your account to start using shared vaults.`, "The invitation can be used once."],
    action: { label: "Accept invitation", url: `${appUrl(req)}/signup?invite=${token}` },
  });
  return json({ id, email, role, invitedBy: user.name, createdAt: now, acceptedAt: null, token, emailed });
});
