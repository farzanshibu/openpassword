import { TRASH_RETENTION_DAYS, type SyncResponse } from "@openpassword/core";
import { requireUser } from "@/server/auth";
import { all, one, run, tx } from "@/server/db";
import { myCollections } from "@/server/collections";
import { releaseItemFiles } from "@/server/files";
import { route } from "@/server/http";
import { countSync } from "@/server/metrics";
import { myVaults } from "@/server/vaults";

interface SyncRow {
  id: string;
  vault_id: string;
  enc: string;
  state: string;
  version: number;
  updated_at: number;
  deleted: number;
}

const DELETED_ENC = JSON.stringify({ iv: "", ct: "" });

/**
 * Delta sync. Without `since`: every live item in every vault I can open. With `since`: items changed
 * since then, including tombstones. (Clients do a full sync when a vault they didn't have appears.)
 */
export const GET = route(async (req) => {
  const { user, account } = requireUser(req);
  const serverTime = Date.now();
  const since = Number(new URL(req.url).searchParams.get("since")) || 0;
  const vaults = myVaults(user.id);
  const ids = vaults.map((v) => v.id);
  let rows: SyncRow[] = [];
  if (ids.length) {
    const marks = ids.map(() => "?").join(",");
    // Purge items that have been in Recently Deleted longer than the retention period. Check first (an
    // index lookup), so a sync only takes the write lock when there's something to purge.
    const cutoff = serverTime - TRASH_RETENTION_DAYS * 864e5;
    const purge = `deleted = 0 AND state = 'trashed' AND trashed_at < ? AND vault_id IN (${marks})`;
    if (one(`SELECT 1 FROM items WHERE ${purge} LIMIT 1`, cutoff, ...ids)) {
      // …with their attachments (unless a copy of the item still uses them)
      const files = tx(() => {
        const purged = all<{ id: string }>(`SELECT id FROM items WHERE ${purge}`, cutoff, ...ids).map((r) => r.id);
        run(`UPDATE items SET deleted = 1, enc = '{}', version = version + 1, updated_at = ? WHERE ${purge}`, serverTime, cutoff, ...ids);
        return releaseItemFiles(purged);
      });
      files.done();
    }
    const cols = "id, vault_id, enc, state, version, updated_at, deleted";
    rows = since
      ? all<SyncRow>(`SELECT ${cols} FROM items WHERE vault_id IN (${marks}) AND updated_at >= ?`, ...ids, since)
      : all<SyncRow>(`SELECT ${cols} FROM items WHERE vault_id IN (${marks}) AND deleted = 0`, ...ids);
  }
  countSync(since ? "delta" : "full", rows.length);
  // Items are most of the response (10,000 items ≈ 10 MB). Their `enc` column already holds the JSON the server
  // stored, so it's spliced in as is instead of being parsed and serialized again for every item.
  const items = rows.map(
    (r) =>
      `{"id":${JSON.stringify(r.id)},"vaultId":${JSON.stringify(r.vault_id)},"enc":${r.deleted ? DELETED_ENC : r.enc},` +
      `"state":${JSON.stringify(r.state)},"version":${Number(r.version)},"updatedAt":${Number(r.updated_at)},"deleted":${r.deleted ? "true" : "false"}}`,
  );
  const rest: Omit<SyncResponse, "items"> = {
    serverTime,
    vaults,
    travelMode: !!user.travel_mode,
    recoveryPublicKey: account.recovery_public_key ? JSON.parse(account.recovery_public_key) : null,
    collections: myCollections(user.id),
  };
  const head = JSON.stringify(rest);
  return new Response(`${head.slice(0, -1)},"items":[${items.join(",")}]}`, {
    headers: { "content-type": "application/json", "cache-control": "no-store" },
  });
});
