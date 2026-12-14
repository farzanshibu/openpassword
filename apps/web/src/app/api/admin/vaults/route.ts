import type { AdminVault } from "@openpassword/core";
import { requireAdmin } from "@/server/auth";
import { all } from "@/server/db";
import { json, route } from "@/server/http";
import { memberCount } from "@/server/vaults";

/** Shared vaults in the account (Personal vaults stay private, even from administrators). */
export const GET = route(async (req) => {
  const { user, account } = requireAdmin(req);
  const rows = all<{ id: string; type: string; enc_attrs: string; created_at: number; updated_at: number; items: number; my_key: string | null; travel_safe: number }>(
    `SELECT v.*, (SELECT COUNT(*) FROM items i WHERE i.vault_id = v.id AND i.deleted = 0) items,
            (SELECT enc_vault_key FROM vault_access a WHERE a.vault_id = v.id AND a.user_id = ?) my_key
       FROM vaults v WHERE v.account_id = ? AND v.type != 'personal' ORDER BY v.created_at`,
    user.id,
    account.id,
  );
  return json(
    rows.map<AdminVault>((r) => ({
      // In Travel Mode, the keys of vaults that aren't safe for travel stay on the server (their names included).
      id: r.id, type: r.type as AdminVault["type"], encAttrs: JSON.parse(r.enc_attrs), encVaultKey: user.travel_mode && !r.travel_safe ? null : r.my_key,
      // People who can open it directly or through a group (e.g. the Shared vault through Team Members).
      memberCount: memberCount(r.id), itemCount: r.items, createdAt: r.created_at, updatedAt: r.updated_at,
    })),
  );
});
