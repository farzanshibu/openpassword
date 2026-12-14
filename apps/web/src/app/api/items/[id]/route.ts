import { itemStateChange, permissionsForChange, type EncBlob, type ItemState } from "@openpassword/core";
import { requireUser } from "@/server/auth";
import { one, run, tx } from "@/server/db";
import { releaseItemFiles, setItemFiles } from "@/server/files";
import { HttpError, body, json, logActivity, noContent, route } from "@/server/http";
import { toItemRecord, vaultAccess, type ItemRow } from "@/server/vaults";
import { msg } from "@openpassword/core";

type Ctx = RouteContext<"/api/items/[id]">;
const STATES: ItemState[] = ["active", "archived", "trashed"];

/**
 * Create or update an item (optimistic concurrency on `baseVersion`). Moving between vaults = changing vaultId.
 * Permissions (the server can't read items, so it judges a save by the item's state and vault):
 *  - new item: Create items (and Import items when `import` is set);
 *  - same state: Edit items; active ↔ archived: Archive items; to or from Recently Deleted: Delete items;
 *  - other vault: Delete items in the old one and Create items in the new one.
 * `fileIds`: the attachments the item uses (current version and history), linked so they're deleted with it.
 */
export const PUT = route<Ctx>(async (req, ctx) => {
  const { id } = await ctx.params;
  const { user, account } = requireUser(req);
  const b = await body<{ vaultId: string; enc: EncBlob; state: ItemState; trashedAt: number | null; baseVersion: number; fileIds?: unknown; import?: boolean }>(req, 5_000_000);
  if (!/^[a-z0-9]{10,40}$/.test(id) || !b.enc?.ct || !b.enc.iv || !STATES.includes(b.state)) throw new HttpError(400, "invalid", "Invalid item");
  if (b.fileIds !== undefined && (!Array.isArray(b.fileIds) || b.fileIds.length > 1000)) throw new HttpError(400, "invalid", "Invalid fileIds");
  const now = Date.now();
  const { row } = tx(() => {
    const existing = one<ItemRow>("SELECT * FROM items WHERE id = ?", id);
    let action = "item.create";
    if (existing) {
      if (existing.deleted) throw new HttpError(410, "deleted", msg("This item was permanently deleted"));
      // Read access first: someone who can't open the vault learns nothing (404).
      vaultAccess(user.id, existing.vault_id, "view_items");
      if (existing.version !== b.baseVersion) {
        throw Object.assign(new HttpError(409, "conflict", msg("This item was changed on another device")), { current: toItemRecord(existing) });
      }
      if (b.vaultId !== existing.vault_id) {
        vaultAccess(user.id, existing.vault_id, permissionsForChange("move_out"));
        vaultAccess(user.id, b.vaultId, permissionsForChange("move_in"));
        action = "item.move";
      } else {
        const change = itemStateChange(existing.state as ItemState, b.state);
        vaultAccess(user.id, b.vaultId, permissionsForChange(change));
        action = change === "edit" ? "item.update" : `item.${change === "unarchive" ? "restore" : change}`;
      }
    } else {
      vaultAccess(user.id, b.vaultId, permissionsForChange(b.import ? "import" : "create"));
      if (b.state !== "active") vaultAccess(user.id, b.vaultId, b.state === "archived" ? "archive_items" : "delete_items");
      if (b.import) action = "item.import";
    }
    const version = (existing?.version ?? 0) + 1;
    run(
      `INSERT INTO items (id, vault_id, enc, state, trashed_at, version, updated_at, deleted) VALUES (?,?,?,?,?,?,?,0)
       ON CONFLICT(id) DO UPDATE SET vault_id = excluded.vault_id, enc = excluded.enc, state = excluded.state,
         trashed_at = excluded.trashed_at, version = excluded.version, updated_at = excluded.updated_at`,
      id, b.vaultId, JSON.stringify(b.enc), b.state, b.state === "trashed" ? (b.trashedAt ?? now) : null, version, now,
    );
    if (Array.isArray(b.fileIds)) setItemFiles(id, b.vaultId, b.fileIds.map(String));
    // In the same transaction: one commit (one disk sync) per save instead of two.
    logActivity(req, account.id, user.id, action, { type: "item", id }, { vaultId: b.vaultId });
    return { row: one<ItemRow>("SELECT * FROM items WHERE id = ?", id)! };
  });
  return json(toItemRecord(row));
});

/** Permanently delete (leaves a tombstone so other devices remove it on their next sync), with its attachments. */
export const DELETE = route<Ctx>(async (req, ctx) => {
  const { id } = await ctx.params;
  const { user, account } = requireUser(req);
  const existing = one<ItemRow>("SELECT * FROM items WHERE id = ?", id);
  if (!existing || existing.deleted) return noContent();
  vaultAccess(user.id, existing.vault_id, "view_items");
  vaultAccess(user.id, existing.vault_id, permissionsForChange("delete"));
  const files = tx(() => {
    run("UPDATE items SET deleted = 1, enc = '{}', version = version + 1, updated_at = ? WHERE id = ?", Date.now(), id);
    return releaseItemFiles([id]);
  });
  files.done();
  logActivity(req, account.id, user.id, "item.delete", { type: "item", id }, { vaultId: existing.vault_id, ...(files.freed ? { freedBytes: files.freed } : {}) });
  return noContent();
});
