import type { EncBlob, PublicKeyJwk, RecoveryKeys } from "@openpassword/core";
import { requireAdmin } from "@/server/auth";
import { all, one, run, tx } from "@/server/db";
import { HttpError, body, json, logActivity, route } from "@/server/http";
import { needPublicKey, needWrappedKey } from "@/server/keys";
import { msg } from "@openpassword/core";

function read(accountId: string, userId: string): RecoveryKeys {
  const a = one<{ recovery_public_key: string | null; recovery_enc_private_key: string | null }>("SELECT recovery_public_key, recovery_enc_private_key FROM accounts WHERE id = ?", accountId)!;
  const holders = all<{ user_id: string; enc_key: string }>("SELECT user_id, enc_key FROM recovery_keys WHERE account_id = ?", accountId);
  return {
    publicKey: a.recovery_public_key ? JSON.parse(a.recovery_public_key) : null,
    encPrivateKey: a.recovery_enc_private_key ? JSON.parse(a.recovery_enc_private_key) : null,
    myEncKey: holders.find((h) => h.user_id === userId)?.enc_key ?? null,
    holderIds: holders.map((h) => h.user_id),
  };
}

export const GET = route(async (req) => {
  const { user, account } = requireAdmin(req);
  return json(read(account.id, user.id));
});

/** Create the account recovery keypair (once) and/or share the recovery key with owners/admins. */
export const PUT = route(async (req) => {
  const { user, account } = requireAdmin(req);
  if (account.type === "individual") throw new HttpError(400, "individual", msg("Account recovery is for family and team accounts"));
  const b = await body<{ publicKey?: PublicKeyJwk; encPrivateKey?: EncBlob; keys: { userId: string; encKey: string }[] }>(req, 2_000_000);
  tx(() => {
    if (b.publicKey) {
      if (account.recovery_public_key) throw new HttpError(409, "exists", msg("Account recovery is already set up"));
      if (!b.encPrivateKey?.ct) throw new HttpError(400, "invalid", "Invalid recovery keys");
      const publicKey = needPublicKey(b.publicKey, "Invalid recovery keys");
      run("UPDATE accounts SET recovery_public_key = ?, recovery_enc_private_key = ? WHERE id = ?", JSON.stringify(publicKey), JSON.stringify(b.encPrivateKey), account.id);
    }
    for (const k of b.keys ?? []) {
      const u = one<{ role: string }>("SELECT role FROM users WHERE id = ? AND account_id = ?", k.userId, account.id);
      if (!u || (u.role !== "owner" && u.role !== "admin") || !k.encKey) throw new HttpError(400, "invalid", msg("Only owners and administrators can hold the recovery key"));
      run("INSERT INTO recovery_keys (user_id, account_id, enc_key) VALUES (?,?,?) ON CONFLICT(user_id) DO UPDATE SET enc_key = excluded.enc_key", k.userId, account.id, needWrappedKey(k.encKey));
    }
  });
  if (b.publicKey) logActivity(req, account.id, user.id, "recovery.setup", { type: "account", id: account.id });
  return json(read(account.id, user.id));
});
