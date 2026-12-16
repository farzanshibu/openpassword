import type { AdminReports } from "@openpassword/core";
import { requireAdmin } from "@/server/auth";
import { all, one, sqlDay } from "@/server/db";
import { json, route } from "@/server/http";
import { memberCount } from "@/server/vaults";

export const GET = route(async (req) => {
  const { account } = requireAdmin(req);
  const since = Date.now() - 30 * 864e5;
  const days = all<{ day: string; ok: number; failed: number }>(
    `SELECT ${sqlDay("created_at")} AS day,
            SUM(CASE WHEN action = 'signin' THEN 1 ELSE 0 END) ok, SUM(CASE WHEN action = 'signin.failed' THEN 1 ELSE 0 END) failed
       FROM activity WHERE account_id = ? AND created_at >= ? AND action IN ('signin', 'signin.failed')
      GROUP BY day ORDER BY day`,
    account.id,
    since,
  );
  const members = all<{ id: string; name: string; email: string; role: string; state: string; last_auth_at: number | null; vaults: number; sessions: number }>(
    `SELECT u.id, u.name, u.email, u.role, u.state, u.last_auth_at,
            (SELECT COUNT(*) FROM vaults v WHERE v.id IN (SELECT vault_id FROM vault_access WHERE user_id = u.id)
                OR v.id IN (SELECT vga.vault_id FROM vault_group_access vga
                             JOIN group_members gm ON gm.group_id = vga.group_id AND gm.user_id = u.id
                             JOIN group_keys gk ON gk.group_id = vga.group_id AND gk.user_id = u.id)) vaults,
            (SELECT COUNT(*) FROM sessions s WHERE s.user_id = u.id AND s.expires_at > ?) sessions
       FROM users u WHERE u.account_id = ? AND u.kind = 'person' ORDER BY u.name`,
    Date.now(),
    account.id,
  );
  const vaults = all<{ id: string; type: string; items: number; updated_at: number }>(
    `SELECT v.id, v.type, v.updated_at,
            (SELECT COUNT(*) FROM items i WHERE i.vault_id = v.id AND i.deleted = 0) items
       FROM vaults v WHERE v.account_id = ? AND v.type != 'personal'`,
    account.id,
  );
  const sh = one<{ created: number; viewed: number; active: number }>(
    `SELECT COUNT(*) created, COALESCE(SUM(views), 0) viewed,
            COALESCE(SUM(CASE WHEN revoked = 0 AND expires_at > ? AND NOT (one_time = 1 AND views > 0) THEN 1 ELSE 0 END), 0) active
       FROM shares WHERE account_id = ?`,
    Date.now(),
    account.id,
  )!;
  // Item usage reported by apps (ids and actions only; titles are encrypted, the admin's app fills them in).
  const usage = (sql: string) => all<Record<string, unknown>>(sql, account.id, since);
  const byAction = Object.fromEntries(
    (usage("SELECT action, COUNT(*) n FROM item_usage WHERE account_id = ? AND created_at >= ? GROUP BY action") as { action: string; n: number }[]).map((r) => [r.action, r.n]),
  );
  const topItems = (
    usage(
      `SELECT item_id, vault_id, COUNT(*) n, MAX(created_at) last_at FROM item_usage WHERE account_id = ? AND created_at >= ?
        GROUP BY item_id, vault_id ORDER BY n DESC, last_at DESC LIMIT 20`,
    ) as { item_id: string; vault_id: string; n: number; last_at: number }[]
  ).map((r) => ({ itemId: r.item_id, vaultId: r.vault_id, count: r.n, lastAt: r.last_at }));
  // service accounts read items too (opw, the SDK): they aren't in the member list, so name them here
  const byMember = (
    usage(
      `SELECT i.user_id, COUNT(*) n, MAX(i.created_at) last_at, MAX(CASE WHEN u.kind = 'service' THEN u.name END) service_name
        FROM item_usage i LEFT JOIN users u ON u.id = i.user_id WHERE i.account_id = ? AND i.created_at >= ? AND i.user_id IS NOT NULL
        GROUP BY i.user_id ORDER BY n DESC LIMIT 50`,
    ) as { user_id: string; n: number; last_at: number; service_name: string | null }[]
  ).map((r) => ({ userId: r.user_id, count: r.n, lastAt: r.last_at, ...(r.service_name !== null ? { serviceAccount: r.service_name } : {}) }));
  const report: AdminReports = {
    signins: days.map((d) => ({ day: d.day, count: d.ok, failed: d.failed })),
    members: members.map((m) => ({ id: m.id, name: m.name, email: m.email, role: m.role as never, state: m.state as never, lastAuthAt: m.last_auth_at, vaults: m.vaults, sessions: m.sessions })),
    vaults: vaults.map((v) => ({ id: v.id, type: v.type as never, items: v.items, members: memberCount(v.id), updatedAt: v.updated_at })),
    shares: sh,
    itemUsage: { byAction, topItems, byMember },
  };
  return json(report);
});
