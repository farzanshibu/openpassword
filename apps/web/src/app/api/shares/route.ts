import type { EncBlob } from "@openpassword/core";
import { requireUser } from "@/server/auth";
import { all, one, run } from "@/server/db";
import { HttpError, body, json, logActivity, policiesOf, route } from "@/server/http";
import { TOKEN_HASH } from "@/server/shares";
import { vaultAccess } from "@/server/vaults";
import { msg } from "@openpassword/core";

export const POST = route(async (req) => {
  const { user, account } = requireUser(req);
  const policies = policiesOf(account.id);
  if (!policies.allowItemSharing) throw new HttpError(403, "policy", msg("Your administrator has turned off item sharing."));
  const b = await body<{ id: string; vaultId: string; itemId: string; enc: EncBlob; expiresAt: number; oneTime: boolean; emails: string[]; tokenHash?: string }>(req, 5_000_000);
  if (user.role === "guest") throw new HttpError(403, "guest", msg("Guests can't share items."));
  // Vault permissions: a share link reveals the item, passwords included (server-enforced).
  vaultAccess(user.id, b.vaultId, "view_items");
  vaultAccess(user.id, b.vaultId, ["copy_and_share_items", "view_and_copy_passwords"]);
  const now = Date.now();
  if (!/^[A-Za-z0-9_-]{16,64}$/.test(b.id ?? "") || !b.enc?.ct) throw new HttpError(400, "invalid", "Invalid share");
  // Format-2 links carry the hash of their retrieval token. Links without one (format 1, from older apps) can be
  // fetched by anyone who learns their id; they still work, but new clients always send a token hash.
  const tokenHash = b.tokenHash == null ? null : String(b.tokenHash).toLowerCase();
  if (tokenHash !== null && !TOKEN_HASH.test(tokenHash)) throw new HttpError(400, "invalid", "Invalid share");
  if (!(b.expiresAt > now) || b.expiresAt > now + policies.maxShareDays * 864e5 + 60_000) {
    throw new HttpError(400, "invalid_expiry", `Links can last at most ${policies.maxShareDays} days`);
  }
  if (one("SELECT 1 FROM shares WHERE id = ?", b.id)) throw new HttpError(409, "exists", "Share exists");
  const emails = (Array.isArray(b.emails) ? b.emails : []).map((e) => String(e).trim().toLowerCase()).filter(Boolean).slice(0, 100);
  run(
    "INSERT INTO shares (id, account_id, item_id, vault_id, created_by, enc, expires_at, one_time, emails, created_at, token_hash) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
    b.id, account.id, b.itemId, b.vaultId, user.id, JSON.stringify(b.enc), b.expiresAt, b.oneTime ? 1 : 0, JSON.stringify(emails), now, tokenHash,
  );
  logActivity(req, account.id, user.id, "item.share", { type: "item", id: b.itemId }, { shareId: b.id, expiresAt: b.expiresAt, oneTime: !!b.oneTime, restricted: emails.length > 0, format: tokenHash ? 2 : 1 });
  return json({ id: b.id, enc: b.enc, expiresAt: b.expiresAt, oneTime: !!b.oneTime, views: 0, emails, sharedBy: user.name, createdAt: now });
});

export const GET = route(async (req) => {
  const { user } = requireUser(req);
  const rows = all<{ id: string; item_id: string; views: number; expires_at: number; one_time: number; revoked: number }>(
    "SELECT id, item_id, views, expires_at, one_time, revoked FROM shares WHERE created_by = ? ORDER BY created_at DESC",
    user.id,
  );
  return json(rows.map((r) => ({ id: r.id, itemId: r.item_id, views: r.views, expiresAt: r.expires_at, oneTime: !!r.one_time, revoked: !!r.revoked })));
});
