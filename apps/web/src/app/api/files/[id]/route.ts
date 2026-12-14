import type { VaultPermissionName } from "@openpassword/core";
import { requireUser } from "@/server/auth";
import { one } from "@/server/db";
import { deleteFile } from "@/server/files";
import { HttpError, noContent, route } from "@/server/http";
import { openBlob } from "@/server/storage";
import { vaultAccess } from "@/server/vaults";
import { msg } from "@openpassword/core";

type Ctx = RouteContext<"/api/files/[id]">;

function fileFor(req: Request, id: string, need: VaultPermissionName) {
  const { user } = requireUser(req);
  const f = one<{ id: string; vault_id: string; user_id: string }>("SELECT id, vault_id, user_id FROM files WHERE id = ?", id);
  if (!f) throw new HttpError(404, "not_found", msg("File not found"));
  vaultAccess(user.id, f.vault_id, "view_items"); // 404 for people who can't open the vault
  vaultAccess(user.id, f.vault_id, need);
  return f;
}

export const GET = route<Ctx>(async (req, ctx) => {
  const { id } = await ctx.params;
  fileFor(req, id, "view_items");
  const blob = await openBlob(id);
  if (!blob) throw new HttpError(404, "not_found", msg("File not found"));
  return new Response(blob.body, {
    headers: { "content-type": "application/octet-stream", "cache-control": "private, no-store" },
  });
});

/** Delete an attachment (removing it from an item). Needs Edit items. */
export const DELETE = route<Ctx>(async (req, ctx) => {
  const { id } = await ctx.params;
  fileFor(req, id, "edit_items");
  deleteFile(id);
  return noContent();
});
