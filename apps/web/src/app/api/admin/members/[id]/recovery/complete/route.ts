import type { MemberRecoveryMaterial } from "@openpassword/core";
import { requireAdmin } from "@/server/auth";
import { all, one, run, tx } from "@/server/db";
import { HttpError, appUrl, body, json, logActivity, route, toUser, type UserRow } from "@/server/http";
import { sendMail } from "@/server/mail";
import { refuseInTravelMode } from "@/server/travel";
import { needWrappedKey } from "@/server/keys";
import { msg } from "@openpassword/core";

type Ctx = RouteContext<"/api/admin/members/[id]/recovery/complete">;

function pending(accountId: string, id: string) {
  const u = one<UserRow>("SELECT * FROM users WHERE id = ? AND account_id = ?", id, accountId);
  if (!u) throw new HttpError(404, "not_found", msg("Person not found"));
  if (u.state !== "recovery_pending") throw new HttpError(409, "state", msg("This person hasn't set a new password yet"));
  return u;
}

/** What the admin's browser needs to restore access: recovery-wrapped vault keys and the new public key. */
export const GET = route<Ctx>(async (req, ctx) => {
  const { id } = await ctx.params;
  const { user: me, account } = requireAdmin(req);
  refuseInTravelMode(me, "Turn off Travel Mode to finish account recovery: it opens vaults that aren't safe for travel.");
  const u = pending(account.id, id);
  const vaults = all<{ vault_id: string; permission: string; recovery_enc_key: string | null }>(
    "SELECT a.vault_id, a.permission, v.recovery_enc_key FROM vault_access a JOIN vaults v ON v.id = a.vault_id WHERE a.user_id = ?",
    id,
  );
  const missing = vaults.filter((v) => !v.recovery_enc_key).length;
  if (missing) console.warn(`[recovery] ${missing} vault(s) of ${u.email} have no recovery key yet and can't be restored`);
  const res: MemberRecoveryMaterial = {
    user: toUser(u),
    publicKey: JSON.parse(u.keyset).publicKey,
    vaults: vaults.filter((v) => v.recovery_enc_key).map((v) => ({ vaultId: v.vault_id, encVaultKey: v.recovery_enc_key!, permission: v.permission as never })),
    groupIds: all<{ group_id: string }>("SELECT group_id FROM group_keys WHERE user_id = ?", id).map((g) => g.group_id),
    wasRecoveryHolder: !!one("SELECT 1 FROM recovery_keys WHERE user_id = ?", id),
  };
  return json(res);
});

/** Stores the vault, group and recovery keys re-wrapped to the person's new public key. */
export const POST = route<Ctx>(async (req, ctx) => {
  const { id } = await ctx.params;
  const { user: me, account } = requireAdmin(req);
  refuseInTravelMode(me, "Turn off Travel Mode to finish account recovery: it opens vaults that aren't safe for travel.");
  const u = pending(account.id, id);
  const b = await body<{ grants: { vaultId: string; encVaultKey: string }[]; groupKeys: { groupId: string; encGroupKey: string }[]; recoveryKey: string | null }>(req, 2_000_000);
  tx(() => {
    const restored = new Set<string>();
    for (const g of b.grants ?? []) {
      run("UPDATE vault_access SET enc_vault_key = ? WHERE vault_id = ? AND user_id = ?", needWrappedKey(g.encVaultKey), g.vaultId, id);
      restored.add(g.vaultId);
    }
    // Vaults that couldn't be restored would only hold undecryptable keys now.
    for (const v of all<{ vault_id: string }>("SELECT vault_id FROM vault_access WHERE user_id = ?", id)) {
      if (!restored.has(v.vault_id)) run("DELETE FROM vault_access WHERE vault_id = ? AND user_id = ?", v.vault_id, id);
    }
    run("DELETE FROM group_keys WHERE user_id = ?", id);
    for (const gk of b.groupKeys ?? []) run("INSERT INTO group_keys (group_id, user_id, enc_group_key) VALUES (?,?,?)", gk.groupId, id, needWrappedKey(gk.encGroupKey));
    run("DELETE FROM recovery_keys WHERE user_id = ?", id);
    if (b.recoveryKey) run("INSERT INTO recovery_keys (user_id, account_id, enc_key) VALUES (?,?,?)", id, account.id, needWrappedKey(b.recoveryKey));
    run("UPDATE users SET state = 'active', recovery_started_at = NULL WHERE id = ?", id);
  });
  logActivity(req, account.id, me.id, "recovery.complete", { type: "user", id }, { vaults: (b.grants ?? []).length });
  void sendMail({
    to: u.email,
    subject: "Your OpenPassword account is recovered",
    title: "You're all set",
    paragraphs: ["An administrator finished recovering your account. Sign in with your new account password and Secret Key."],
    action: { label: "Sign in", url: `${appUrl(req)}/signin?add=1` },
  });
  return json(toUser(one<UserRow>("SELECT * FROM users WHERE id = ?", id)!));
});
