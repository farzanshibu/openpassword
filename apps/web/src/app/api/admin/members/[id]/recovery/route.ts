import crypto from "node:crypto";
import { requireAdmin } from "@/server/auth";
import { one, run } from "@/server/db";
import { HttpError, appUrl, json, logActivity, noContent, route, sha256hex, type UserRow } from "@/server/http";
import { sendMail } from "@/server/mail";
import { assertRecoveryAllowed } from "@/server/recovery";
import { msg } from "@openpassword/core";

type Ctx = RouteContext<"/api/admin/members/[id]/recovery">;

/**
 * Start account recovery for someone who lost their password or Secret Key. They get a link to set a
 * new password; their access is restored when an admin completes recovery with the recovery key.
 */
export const POST = route<Ctx>(async (req, ctx) => {
  const { id } = await ctx.params;
  const { user: me, account } = requireAdmin(req);
  if (!account.recovery_public_key) throw new HttpError(400, "no_recovery", msg("Set up account recovery first (Admin console → People)."));
  const u = one<UserRow>("SELECT * FROM users WHERE id = ? AND account_id = ? AND kind = 'person'", id, account.id);
  if (!u) throw new HttpError(404, "not_found", msg("Person not found"));
  if (id === me.id) throw new HttpError(400, "self", msg("Ask another owner or administrator to recover your account"));
  if (u.role === "owner" && me.role !== "owner") throw new HttpError(403, "forbidden", msg("Only owners can recover an owner"));
  if (u.state !== "active" && u.state !== "recovery") throw new HttpError(409, "state", msg("This person can't be recovered right now"));
  assertRecoveryAllowed(u);
  const token = crypto.randomBytes(24).toString("base64url");
  run("UPDATE users SET state = 'recovery', recovery_token_hash = ?, recovery_started_at = ? WHERE id = ?", sha256hex(token), Date.now(), id);
  run("DELETE FROM sessions WHERE user_id = ?", id);
  const link = `${appUrl(req)}/recover?token=${token}`;
  const emailed = await sendMail({
    to: u.email,
    subject: `Recover your ${account.name} account`,
    title: "Recover your account",
    paragraphs: [`${me.name} started recovering your OpenPassword account. Choose a new account password to get back in.`, "You'll get a new Secret Key. The link expires in 7 days."],
    action: { label: "Recover account", url: link },
  });
  logActivity(req, account.id, me.id, "recovery.start", { type: "user", id });
  return json({ link, emailed });
});

export const DELETE = route<Ctx>(async (req, ctx) => {
  const { id } = await ctx.params;
  const { user: me, account } = requireAdmin(req);
  const u = one<UserRow>("SELECT * FROM users WHERE id = ? AND account_id = ?", id, account.id);
  if (!u || u.state !== "recovery") throw new HttpError(409, "state", msg("Recovery can only be cancelled before the person sets a new password"));
  run("UPDATE users SET state = 'active', recovery_token_hash = NULL, recovery_started_at = NULL WHERE id = ?", id);
  logActivity(req, account.id, me.id, "recovery.cancel", { type: "user", id });
  return noContent();
});
