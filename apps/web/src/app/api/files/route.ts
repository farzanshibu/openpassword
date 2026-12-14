import type { StorageDetails } from "@openpassword/core";
import { requireUser } from "@/server/auth";
import { all, run, tx } from "@/server/db";
import { linkFile } from "@/server/files";
import { HttpError, json, logActivity, newId, route } from "@/server/http";
import { countUpload } from "@/server/metrics";
import { assertQuota, storageUsage } from "@/server/quota";
import { putBlob, removeBlobs } from "@/server/storage";
import { myVaults, vaultAccess } from "@/server/vaults";
import { msg } from "@openpassword/core";

const MAX_FILE = 50 * 1024 * 1024;

/**
 * Attachment storage used by my account, and its limit (null = unlimited) — plus how many attachments there are
 * and the part of the storage in each vault I can open.
 */
export const GET = route(async (req) => {
  const { user, account } = requireUser(req);
  const usage = storageUsage(account.id);
  const count = all<{ n: number }>("SELECT COUNT(*) n FROM files WHERE account_id = ?", account.id)[0]?.n ?? 0;
  const mine = new Set(myVaults(user.id).map((v) => v.id));
  const byVault = all<{ vault_id: string; used: number; n: number }>("SELECT vault_id, SUM(size) used, COUNT(*) n FROM files WHERE account_id = ? GROUP BY vault_id", account.id)
    .filter((r) => mine.has(r.vault_id))
    .map((r) => ({ vaultId: r.vault_id, used: r.used, count: r.n }));
  return json({ ...usage, count, byVault } satisfies StorageDetails);
});

/**
 * Upload an attachment that the client already encrypted with the vault key. Needs Create items or Edit items in
 * the vault. `itemId`: the item it's for, so it's deleted with the item.
 */
export const POST = route(async (req) => {
  const { user, account } = requireUser(req);
  const q = new URL(req.url).searchParams;
  const vaultId = q.get("vaultId") ?? "";
  const itemId = q.get("itemId");
  if (itemId !== null && !/^[a-z0-9]{10,40}$/.test(itemId)) throw new HttpError(400, "invalid", "Invalid item");
  const { access } = vaultAccess(user.id, vaultId, "view_items");
  if (!(access.permissions & (2 | 4))) vaultAccess(user.id, vaultId, "edit_items"); // 403 naming Edit items
  const len = Number(req.headers.get("content-length") ?? 0);
  if (len > MAX_FILE + 64) throw new HttpError(413, "too_large", msg("Files can be up to 50 MB"));
  // Fail before reading the body when the declared size already doesn't fit.
  if (len > 0) assertQuota(account.id, len);
  const bytes = new Uint8Array(await req.arrayBuffer());
  if (bytes.length > MAX_FILE + 64) throw new HttpError(413, "too_large", msg("Files can be up to 50 MB"));
  if (bytes.length < 28) throw new HttpError(400, "invalid", msg("Empty file"));
  const id = newId();
  await putBlob(id, bytes);
  let storage;
  try {
    // Check and record in one write transaction, so parallel uploads can't overshoot the quota together.
    storage = tx(() => {
      const usage = assertQuota(account.id, bytes.length);
      run("INSERT INTO files (id, account_id, vault_id, user_id, size, created_at) VALUES (?,?,?,?,?,?)", id, account.id, vaultId, user.id, bytes.length, Date.now());
      if (itemId) linkFile(id, itemId, vaultId);
      return { used: usage.used + bytes.length, limit: usage.limit };
    });
  } catch (e) {
    removeBlobs([id]);
    throw e;
  }
  countUpload();
  logActivity(req, account.id, user.id, "file.upload", { type: "file", id }, { vaultId, size: bytes.length, ...(itemId ? { itemId } : {}) });
  return json({ id, size: bytes.length, storage });
});
