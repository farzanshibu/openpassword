import { requireUser } from "@/server/auth";
import { all } from "@/server/db";
import { json, route } from "@/server/http";

/** Groups that can be given access to vaults (they have keys), with their public keys. */
export const GET = route(async (req) => {
  const { user, account } = requireUser(req, { active: true });
  if (user.role === "guest") return json([]); // guests can't see the account's groups
  const rows = all<{ id: string; name: string; public_key: string; members: number }>(
    `SELECT g.id, g.name, g.public_key, (SELECT COUNT(*) FROM group_members gm WHERE gm.group_id = g.id) members
       FROM groups_ g WHERE g.account_id = ? AND g.public_key IS NOT NULL AND NOT (g.builtin = 1 AND g.name IN ('Owners', 'Administrators')) ORDER BY g.builtin DESC, g.name`,
    account.id,
  );
  return json(rows.map((r) => ({ id: r.id, name: r.name, publicKey: JSON.parse(r.public_key), memberCount: r.members })));
});
