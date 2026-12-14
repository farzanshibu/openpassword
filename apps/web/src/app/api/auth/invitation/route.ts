import { one } from "@/server/db";
import { HttpError, json, route, sha256hex } from "@/server/http";
import { ssoForAccountId } from "@/server/sso";
import { msg } from "@openpassword/core";

export const GET = route(async (req) => {
  const token = new URL(req.url).searchParams.get("token") ?? "";
  const inv = one<{ email: string; role: string; account_id: string; account_name: string; inviter: string; accepted_at: number | null; scim_suspended: number }>(
    `SELECT i.email, i.role, i.accepted_at, i.scim_suspended, i.account_id, a.name account_name, u.name inviter
       FROM invitations i JOIN accounts a ON a.id = i.account_id LEFT JOIN users u ON u.id = i.invited_by
      WHERE i.token_hash = ?`,
    sha256hex(token),
  );
  if (!inv || inv.accepted_at || inv.scim_suspended) throw new HttpError(404, "not_found", msg("This invitation link is invalid or has already been used."));
  const sso = ssoForAccountId(inv.account_id);
  return json({ email: inv.email, accountName: inv.account_name, invitedBy: inv.inviter ?? "An administrator", role: inv.role, sso: sso.enabled, ssoEnforced: sso.enabled && sso.enforce });
});
