import "server-only";
import { all, claimJob, one, run, tx } from "./db";
import { logger } from "./log";
import { isFileId, removeBlobs, sweepBlobs } from "./storage";

export { isFileId };

/**
 * Attachment lifecycle. Items are end-to-end encrypted, so the server can't see which attachments an item uses;
 * apps tell it (the file ids, never names): when uploading (`itemId`), when saving an item (`fileIds` — the current
 * version and its history), and in a whole-vault reconcile (see POST /api/files/reconcile). The server keeps those
 * links in `file_refs` and:
 *  - deletes an item's attachments when the item is deleted permanently or purged from Recently Deleted, unless
 *    another item (a copy) still uses them;
 *  - deletes a vault's attachments with the vault;
 *  - garbage-collects (at startup and hourly, in one server process at a time): attachments of vaults that no longer
 *    exist, linked attachments no item uses any more (after an hour), links to items that were never saved (after a
 *    day), encrypted files on disk (or in the S3 bucket) without a database row (after an hour), item-usage events
 *    past their retention, and expired sign-in handshakes and one-time token records.
 * Attachments uploaded by older apps that never linked them are only removed by a reconcile, which sees every
 * item of the vault, or with their vault.
 */

const HOUR = 3600_000;
const DAY = 24 * HOUR;
/** Deletes file rows (in the caller's transaction, if any) and returns what to remove from disk afterwards. */
function deleteFileRows(ids: string[]): { ids: string[]; bytes: number } {
  let bytes = 0;
  for (const id of ids) {
    bytes += one<{ size: number }>("SELECT size FROM files WHERE id = ?", id)?.size ?? 0;
    run("DELETE FROM file_refs WHERE file_id = ?", id);
    run("DELETE FROM files WHERE id = ?", id);
  }
  return { ids, bytes };
}

/** Links an uploaded or saved attachment to an item (only files of that vault). */
export function linkFile(fileId: string, itemId: string, vaultId: string) {
  if (!one("SELECT 1 FROM files WHERE id = ? AND vault_id = ?", fileId, vaultId)) return false;
  run("INSERT INTO file_refs (file_id, item_id) VALUES (?, ?) ON CONFLICT DO NOTHING", fileId, itemId);
  run("UPDATE files SET linked = 1 WHERE id = ?", fileId);
  return true;
}

/** The item now uses exactly these attachments (of its vault). Files it no longer uses are collected later. */
export function setItemFiles(itemId: string, vaultId: string, fileIds: string[]): number {
  run("DELETE FROM file_refs WHERE item_id = ?", itemId);
  let n = 0;
  for (const id of new Set(fileIds)) if (isFileId(id) && linkFile(id, itemId, vaultId)) n++;
  return n;
}

/**
 * Removes the items' links and deletes the attachments no other item uses. Call inside the transaction that
 * deletes the items; returns a function that removes the encrypted files once it committed.
 */
export function releaseItemFiles(itemIds: string[]): { freed: number; done: () => void } {
  const orphans: string[] = [];
  for (const itemId of itemIds) {
    const files = all<{ file_id: string }>("SELECT file_id FROM file_refs WHERE item_id = ?", itemId).map((r) => r.file_id);
    run("DELETE FROM file_refs WHERE item_id = ?", itemId);
    for (const f of files) if (!one("SELECT 1 FROM file_refs WHERE file_id = ? LIMIT 1", f)) orphans.push(f);
  }
  const { ids, bytes } = deleteFileRows(orphans);
  return { freed: bytes, done: () => removeBlobs(ids) };
}

/** Deletes every attachment of a vault (call inside the vault-deleting transaction). */
export function releaseVaultFiles(vaultId: string): () => void {
  const ids = all<{ id: string }>("SELECT id FROM files WHERE vault_id = ?", vaultId).map((r) => r.id);
  deleteFileRows(ids);
  return () => removeBlobs(ids);
}

/** Deletes one attachment (an app removing it explicitly). */
export function deleteFile(id: string) {
  tx(() => deleteFileRows([id]));
  removeBlobs([id]);
}

/**
 * Client-assisted reconcile of one vault: `refs` must list every live item of the vault (as of `syncedAt`) with the
 * attachments it uses. Links them, then deletes attachments of the vault that no item uses and that are older
 * than a day (so uploads for items still being edited survive).
 */
export function reconcileVault(vaultId: string, refs: Record<string, string[]>, now = Date.now()): { linked: number; deleted: number; freed: number; remove: () => void } {
  let linked = 0;
  const live = all<{ id: string }>("SELECT id FROM items WHERE vault_id = ? AND deleted = 0", vaultId).map((r) => r.id);
  for (const itemId of live) linked += setItemFiles(itemId, vaultId, refs[itemId] ?? []);
  const unused = all<{ id: string }>(
    `SELECT f.id FROM files f WHERE f.vault_id = ? AND f.created_at < ? AND NOT EXISTS (SELECT 1 FROM file_refs r WHERE r.file_id = f.id)`,
    vaultId,
    now - DAY,
  ).map((r) => r.id);
  const { ids, bytes } = deleteFileRows(unused);
  return { linked, deleted: ids.length, freed: bytes, remove: () => removeBlobs(ids) };
}

const EVENTS_RETENTION_DAYS = () => {
  const n = Number(process.env.EVENTS_RETENTION_DAYS);
  return Number.isFinite(n) && n > 0 ? n : 120;
};
export const eventsRetentionDays = EVENTS_RETENTION_DAYS;

/**
 * One garbage-collection pass. Safe to run in several processes at once. The database part is done before the first
 * await, so callers see its effect immediately; the stored files follow.
 */
export async function collectGarbage(now = Date.now()) {
  const doomed = tx(() => {
    // attachments of vaults that no longer exist
    const gone = all<{ id: string }>("SELECT id FROM files WHERE vault_id NOT IN (SELECT id FROM vaults)").map((r) => r.id);
    // links to items deleted for good, or never saved (an editor closed without saving) after a day
    run("DELETE FROM file_refs WHERE item_id IN (SELECT id FROM items WHERE deleted = 1)");
    run(
      `DELETE FROM file_refs WHERE NOT EXISTS (SELECT 1 FROM items i WHERE i.id = file_refs.item_id)
         AND file_id IN (SELECT id FROM files WHERE created_at < ?)`,
      now - DAY,
    );
    // linked attachments no item uses any more
    const unused = all<{ id: string }>(
      `SELECT f.id FROM files f WHERE f.linked = 1 AND f.created_at < ? AND NOT EXISTS (SELECT 1 FROM file_refs r WHERE r.file_id = f.id)`,
      now - HOUR,
    ).map((r) => r.id);
    run("DELETE FROM item_usage WHERE created_at < ?", now - EVENTS_RETENTION_DAYS() * DAY);
    run("DELETE FROM srp_handshakes WHERE expires_at < ?", now);
    run("DELETE FROM used_tokens WHERE expires_at < ?", now);
    return deleteFileRows([...new Set([...gone, ...unused])]);
  });
  removeBlobs(doomed.ids);
  // encrypted files without a row: an upload that failed half-way, rows removed by a migration, a deletion that failed
  const strays = await sweepBlobs(now - HOUR, (id) => !!one("SELECT 1 FROM files WHERE id = ?", id));
  if (doomed.ids.length || strays) logger.info("attachments cleaned up", { deleted: doomed.ids.length, bytes: doomed.bytes, strayFiles: strays });
  return { deleted: doomed.ids.length, bytes: doomed.bytes, strays };
}

const g = globalThis as unknown as { __opwGc?: ReturnType<typeof setInterval> };

/**
 * Runs a pass now and then hourly. Every server process schedules it; with several of them (one database), the
 * job_runs row lets only one run each hour's pass (a pass is safe to repeat, this just avoids doing the work N times).
 */
export function startGarbageCollection() {
  if (g.__opwGc) return;
  const pass = () => {
    try {
      if (!claimJob("garbage-collection", HOUR)) return;
    } catch (e) {
      logger.warn("attachment clean-up failed", { error: (e as Error).message });
      return;
    }
    collectGarbage().catch((e: Error) => logger.warn("attachment clean-up failed", { error: e.message }));
  };
  pass();
  g.__opwGc = setInterval(pass, HOUR);
  g.__opwGc.unref?.();
}
