import { requireUser } from "@/server/auth";
import { run } from "@/server/db";
import { HttpError, body, noContent, route } from "@/server/http";
import { vaultAccess } from "@/server/vaults";
import { needWrappedKey } from "@/server/keys";
import { msg } from "@openpassword/core";

/** Any member who can open a vault adds the recovery copy of its key when it's missing. */
export const PUT = route<RouteContext<"/api/vaults/[id]/recovery">>(async (req, ctx) => {
  const { id } = await ctx.params;
  const { user, account } = requireUser(req);
  const { vault } = vaultAccess(user.id, id, "view");
  if (!account.recovery_public_key) throw new HttpError(400, "no_recovery", msg("Account recovery isn't set up"));
  const b = await body<{ encVaultKey: string }>(req, 10_000);
  needWrappedKey(b.encVaultKey, "Invalid key");
  if (!vault.recovery_enc_key) run("UPDATE vaults SET recovery_enc_key = ? WHERE id = ?", b.encVaultKey, id);
  return noContent();
});
