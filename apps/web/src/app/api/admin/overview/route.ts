import { requireAdmin } from "@/server/auth";
import { one } from "@/server/db";
import { json, route, toAccount } from "@/server/http";
import { recentActivity } from "@/server/admin";

export const GET = route(async (req) => {
  const { account } = requireAdmin(req);
  const n = (sql: string, ...more: number[]) => one<{ n: number }>(sql, account.id, ...more)!.n;
  return json({
    account: toAccount(account),
    counts: {
      members: n("SELECT COUNT(*) n FROM users WHERE account_id = ? AND kind = 'person' AND state = 'active'"),
      pending: n("SELECT COUNT(*) n FROM users WHERE account_id = ? AND kind = 'person' AND state = 'invited'"),
      invited: n("SELECT COUNT(*) n FROM invitations WHERE account_id = ? AND accepted_at IS NULL"),
      suspended: n("SELECT COUNT(*) n FROM users WHERE account_id = ? AND state = 'suspended'"),
      guests: n("SELECT COUNT(*) n FROM users WHERE account_id = ? AND kind = 'person' AND role = 'guest' AND state != 'suspended'"),
      vaults: n("SELECT COUNT(*) n FROM vaults WHERE account_id = ?"),
      items: n("SELECT COUNT(*) n FROM items i JOIN vaults v ON v.id = i.vault_id WHERE v.account_id = ? AND i.deleted = 0"),
      groups: n("SELECT COUNT(*) n FROM groups_ WHERE account_id = ?"),
      shares: n("SELECT COUNT(*) n FROM shares WHERE account_id = ? AND revoked = 0 AND expires_at > ?", Date.now()),
    },
    recentActivity: recentActivity(account.id, { limit: 8 }),
  });
});
