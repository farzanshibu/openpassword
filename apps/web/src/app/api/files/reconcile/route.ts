import { requireUser } from "@/server/auth";
import { all, tx } from "@/server/db";
import { isFileId, reconcileVault } from "@/server/files";
import { HttpError, body, json, logActivity, route } from "@/server/http";
import { vaultAccess } from "@/server/vaults";
import { msg } from "@openpassword/core";

const ID = /^[a-z0-9]{10,40}$/;

/**
 * Client-assisted attachment clean-up for one vault. The app lists every live item of the vault with the
 * attachments it uses (it can decrypt them; the server can't), as of its last sync. The server links them and
 * deletes the vault's attachments that no item uses and that are more than a day old — e.g. those of items deleted
 * by older apps, which never told the server. Needs Delete items in the vault.
 * 409 `stale` when the vault changed after `syncedAt`, `incomplete` when an item is missing from `refs`.
 */
export const POST = route(async (req) => {
  const { user, account } = requireUser(req, { active: true });
  const b = await body<{ vaultId: string; syncedAt: number; refs: Record<string, string[]> }>(req, 2_000_000);
  if (!b || typeof b.refs !== "object" || b.refs === null || typeof b.syncedAt !== "number") throw new HttpError(400, "invalid", msg("Invalid request"));
  vaultAccess(user.id, b.vaultId, "view_items");
  vaultAccess(user.id, b.vaultId, "delete_items");
  for (const [itemId, files] of Object.entries(b.refs)) {
    if (!ID.test(itemId) || !Array.isArray(files) || files.length > 1000 || !files.every(isFileId)) throw new HttpError(400, "invalid", "Invalid refs");
  }
  const r = tx(() => {
    const live = all<{ id: string; updated_at: number }>("SELECT id, updated_at FROM items WHERE vault_id = ? AND deleted = 0", b.vaultId);
    if (live.some((i) => i.updated_at > b.syncedAt)) throw new HttpError(409, "stale", msg("Items in this vault changed since your last sync. Sync and try again."));
    if (live.some((i) => !(i.id in b.refs))) throw new HttpError(409, "incomplete", msg("Every item of the vault must be listed. Sync and try again."));
    return reconcileVault(b.vaultId, b.refs);
  });
  r.remove();
  if (r.deleted) logActivity(req, account.id, user.id, "file.cleanup", { type: "vault", id: b.vaultId }, { deleted: r.deleted, freedBytes: r.freed });
  return json({ linked: r.linked, deleted: r.deleted, freed: r.freed });
});
