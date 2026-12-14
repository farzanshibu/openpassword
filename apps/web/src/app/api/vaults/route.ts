import { ALL_PERMISSIONS, type EncBlob, type VaultType } from "@openpassword/core";
import { requireUser } from "@/server/auth";
import { one, run, tx } from "@/server/db";
import { HttpError, body, json, logActivity, route } from "@/server/http";
import { effectiveAccess, toVaultRecord, type VaultRow } from "@/server/vaults";
import { needWrappedKey } from "@/server/keys";
import { isWrappedKey } from "@openpassword/core";
import { msg } from "@openpassword/core";

export const POST = route(async (req) => {
  const { user, account } = requireUser(req, { active: true });
  const b = await body<{ id: string; type: VaultType; encAttrs: EncBlob; encVaultKey: string; recoveryEncVaultKey?: string | null }>(req);
  if (!/^[a-z0-9]{10,40}$/.test(b.id ?? "") || !b.encAttrs?.ct || !isWrappedKey(b.encVaultKey)) throw new HttpError(400, "invalid", "Invalid vault");
  const type: VaultType = b.type === "everyone" ? "everyone" : "shared";
  if (user.role === "guest") throw new HttpError(403, "guest", msg("Guests can't create vaults"));
  if (type === "everyone" && user.role !== "owner" && user.role !== "admin") throw new HttpError(403, "forbidden", msg("Only administrators can create this vault"));
  if (one("SELECT 1 FROM vaults WHERE id = ?", b.id)) throw new HttpError(409, "exists", msg("Vault already exists"));
  const now = Date.now();
  tx(() => {
    run(
      "INSERT INTO vaults (id, account_id, type, enc_attrs, recovery_enc_key, created_by, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?)",
      b.id, account.id, type, JSON.stringify(b.encAttrs), account.recovery_public_key && b.recoveryEncVaultKey != null ? needWrappedKey(b.recoveryEncVaultKey) : null, user.id, now, now,
    );
    run("INSERT INTO vault_access (vault_id, user_id, enc_vault_key, permission, permissions, granted_at) VALUES (?,?,?,?,?,?)", b.id, user.id, b.encVaultKey, "manage", ALL_PERMISSIONS, now);
  });
  logActivity(req, account.id, user.id, "vault.create", { type: "vault", id: b.id }, { vaultType: type });
  return json(toVaultRecord(one<VaultRow>("SELECT * FROM vaults WHERE id = ?", b.id)!, effectiveAccess(user.id, b.id)!));
});
