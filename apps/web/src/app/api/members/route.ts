import type { MemberInfo } from "@openpassword/core";
import { requireUser } from "@/server/auth";
import { all } from "@/server/db";
import { json, route, toUser, type UserRow } from "@/server/http";

/** People in my account with their public keys (needed to share vaults end-to-end). Guests only see themselves. */
export const GET = route(async (req) => {
  const { user, account } = requireUser(req, { active: true });
  const rows =
    user.role === "guest"
      ? all<UserRow>("SELECT * FROM users WHERE id = ?", user.id)
      : all<UserRow>("SELECT * FROM users WHERE account_id = ? AND state != 'suspended' AND role != 'provisioner' ORDER BY name", account.id);
  return json(rows.map<MemberInfo>((r) => ({ ...toUser(r), publicKey: JSON.parse(r.keyset).publicKey })));
});
