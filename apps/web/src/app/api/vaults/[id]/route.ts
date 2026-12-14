import type { EncBlob } from "@openpassword/core";
import { requireUser } from "@/server/auth";
import { one, run, tx } from "@/server/db";
import { releaseVaultFiles } from "@/server/files";
import { HttpError, body, json, logActivity, noContent, route } from "@/server/http";
import { refuseInTravelMode } from "@/server/travel";
import { toVaultRecord, vaultAccess, type VaultRow } from "@/server/vaults";
import { msg } from "@openpassword/core";

export const PATCH = route<RouteContext<"/api/vaults/[id]">>(async (req, ctx) => {
  const { id } = await ctx.params;
  const { user, account } = requireUser(req);
  const { access } = vaultAccess(user.id, id, "manage_vault");
  const b = await body<{ encAttrs?: EncBlob; travelSafe?: boolean }>(req);
  if (b.encAttrs !== undefined) {
    if (!b.encAttrs?.ct) throw new HttpError(400, "invalid", "Invalid vault attributes");
    run("UPDATE vaults SET enc_attrs = ?, updated_at = ? WHERE id = ?", JSON.stringify(b.encAttrs), Date.now(), id);
    logActivity(req, account.id, user.id, "vault.update", { type: "vault", id });
  }
  if (typeof b.travelSafe === "boolean") {
    // Changing which vaults are safe for travel would bring hidden vaults back (see server/travel.ts).
    refuseInTravelMode(user, "Turn off Travel Mode to change which vaults are safe for travel.");
    run("UPDATE vaults SET travel_safe = ?, updated_at = ? WHERE id = ?", b.travelSafe ? 1 : 0, Date.now(), id);
    logActivity(req, account.id, user.id, "vault.travel_safe", { type: "vault", id }, { travelSafe: b.travelSafe });
  }
  return json(toVaultRecord(one<VaultRow>("SELECT * FROM vaults WHERE id = ?", id)!, access));
});

export const DELETE = route<RouteContext<"/api/vaults/[id]">>(async (req, ctx) => {
  const { id } = await ctx.params;
  const { user, account } = requireUser(req);
  const { vault } = vaultAccess(user.id, id, "manage_vault");
  if (vault.type === "personal") throw new HttpError(400, "personal", msg("Your Personal vault can't be deleted"));
  // The vault's items, attachments (rows now, encrypted files once committed) and the vault itself.
  const removeFiles = tx(() => {
    run("DELETE FROM items WHERE vault_id = ?", id);
    const remove = releaseVaultFiles(id);
    run("DELETE FROM vaults WHERE id = ?", id);
    return remove;
  });
  removeFiles();
  logActivity(req, account.id, user.id, "vault.delete", { type: "vault", id });
  return noContent();
});
