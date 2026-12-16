import "server-only";
import type { ActivityEntry, GroupInfo } from "@openpassword/core";
import { all, one, run, tx } from "./db";
import { removeBlobs } from "./storage";
import { HttpError } from "./http";
import { needWrappedKey } from "./keys";

export interface GroupRow {
  id: string;
  account_id: string;
  name: string;
  description: string;
  builtin: number;
  public_key: string | null;
  enc_private_key: string | null;
  created_at: number;
  scim_managed?: number;
}

export function groupInfo(g: GroupRow, viewerId?: string): GroupInfo {
  const members = all<{ user_id: string }>("SELECT user_id FROM group_members WHERE group_id = ?", g.id).map((r) => r.user_id);
  const holders = all<{ user_id: string; enc_group_key: string }>("SELECT user_id, enc_group_key FROM group_keys WHERE group_id = ?", g.id);
  return {
    id: g.id,
    name: g.name,
    description: g.description,
    builtin: !!g.builtin,
    scimManaged: !!g.scim_managed,
    memberIds: members,
    createdAt: g.created_at,
    publicKey: g.public_key ? JSON.parse(g.public_key) : null,
    encPrivateKey: g.enc_private_key ? JSON.parse(g.enc_private_key) : null,
    myEncGroupKey: holders.find((h) => h.user_id === viewerId)?.enc_group_key ?? null,
    keyHolderIds: holders.map((h) => h.user_id),
    vaultIds: all<{ vault_id: string }>("SELECT vault_id FROM vault_group_access WHERE group_id = ?", g.id).map((r) => r.vault_id),
  };
}

/** Owners/admins of the account hold every group key and the recovery key, so they can add people. */
export const isManager = (role: string) => role === "owner" || role === "admin";

export function putGroupKeys(accountId: string, groupId: string, keys: { userId: string; encGroupKey: string }[] | undefined) {
  for (const k of keys ?? []) {
    if (!k.encGroupKey || !one("SELECT 1 FROM users WHERE id = ? AND account_id = ?", k.userId, accountId)) throw new HttpError(400, "invalid", "Invalid group key");
    run("INSERT INTO group_keys (group_id, user_id, enc_group_key) VALUES (?,?,?) ON CONFLICT(group_id, user_id) DO UPDATE SET enc_group_key = excluded.enc_group_key", groupId, k.userId, needWrappedKey(k.encGroupKey, "Invalid group key"));
  }
}

/** Remove a person, their Personal vault and its attachments. */
export function deleteUser(userId: string) {
  const personal = all<{ id: string }>("SELECT id FROM vaults WHERE type = 'personal' AND created_by = ?", userId).map((v) => v.id);
  const files = personal.flatMap((v) => all<{ id: string }>("SELECT id FROM files WHERE vault_id = ?", v));
  tx(() => {
    for (const v of personal) {
      run("DELETE FROM items WHERE vault_id = ?", v);
      run("DELETE FROM files WHERE vault_id = ?", v);
      run("DELETE FROM vaults WHERE id = ?", v);
    }
    run("DELETE FROM users WHERE id = ?", userId);
  });
  removeBlobs(files.map((f) => f.id));
}

export function syncBuiltinRoleGroups(accountId: string, userId: string, role: string) {
  const g = (name: string) => one<{ id: string }>("SELECT id FROM groups_ WHERE account_id = ? AND name = ? AND builtin = 1", accountId, name)?.id;
  const owners = g("Owners");
  const admins = g("Administrators");
  if (owners) run(role === "owner" ? "INSERT INTO group_members VALUES (?, ?) ON CONFLICT DO NOTHING" : "DELETE FROM group_members WHERE group_id = ? AND user_id = ?", owners, userId);
  if (admins) run(role === "admin" ? "INSERT INTO group_members VALUES (?, ?) ON CONFLICT DO NOTHING" : "DELETE FROM group_members WHERE group_id = ? AND user_id = ?", admins, userId);
}

type ActivityQuery = { before?: number; limit?: number; action?: string; userId?: string };

/**
 * The activity log for people to read. An import records one entry per item, so a 300-item import would bury
 * everything else; consecutive imports by the same person into the same vault (no more than 10 minutes apart)
 * come back as one entry with `details.count`. The stored entries are untouched (the events API still has each one).
 * The merged entry takes the id and time of the oldest item in the run, so paging by time and de-duplicating by id
 * keeps working.
 */
export function recentActivity(accountId: string, q: ActivityQuery): ActivityEntry[] {
  const limit = Math.min(200, q.limit ?? 50);
  const MERGE_GAP_MS = 10 * 60 * 1000;
  const out: ActivityEntry[] = [];
  const seen = new Set<string>();
  let before = q.before;
  for (let scanned = 0; scanned < 5000; ) {
    const batch = rawActivity(accountId, { ...q, before, limit: 200 });
    const fresh = batch.filter((e) => !seen.has(e.id));
    if (!fresh.length) break;
    for (const e of fresh) {
      seen.add(e.id);
      const prev = out.at(-1);
      if (prev && prev.action === "item.import" && e.action === "item.import" && prev.userId === e.userId && prev.details.vaultId === e.details.vaultId && prev.createdAt - e.createdAt <= MERGE_GAP_MS) {
        prev.id = e.id;
        prev.createdAt = e.createdAt;
        prev.details = { ...prev.details, count: (Number(prev.details.count) || 1) + 1 };
      } else out.push(e);
    }
    scanned += batch.length;
    if (out.length > limit || batch.length < 200) break;
    before = batch[batch.length - 1].createdAt + 1; // +1 ms: rows sharing the last timestamp are skipped by `seen`, not lost
  }
  return out.slice(0, limit);
}

function rawActivity(accountId: string, q: ActivityQuery): ActivityEntry[] {
  const where = ["a.account_id = ?"];
  const params: (string | number)[] = [accountId];
  if (q.before) {
    where.push("a.created_at < ?");
    params.push(q.before);
  }
  if (q.action) {
    where.push("a.action LIKE ?");
    params.push(q.action + "%");
  }
  if (q.userId) {
    where.push("a.user_id = ?");
    params.push(q.userId);
  }
  const rows = all<{ id: string; user_id: string | null; user_name: string | null; action: string; target_type: string | null; target_id: string | null; details: string; ip: string | null; created_at: number }>(
    `SELECT a.*, u.name user_name FROM activity a LEFT JOIN users u ON u.id = a.user_id
      WHERE ${where.join(" AND ")} ORDER BY a.created_at DESC LIMIT ?`,
    ...params,
    Math.min(200, q.limit ?? 50),
  );
  return rows.map((r) => ({
    id: r.id, userId: r.user_id, userName: r.user_name, action: r.action, targetType: r.target_type,
    targetId: r.target_id, details: JSON.parse(r.details), ip: r.ip, createdAt: r.created_at,
  }));
}

