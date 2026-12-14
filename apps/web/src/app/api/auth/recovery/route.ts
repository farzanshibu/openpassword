import type { Keyset } from "@openpassword/core";
import { throttle, validateKeyset, validateSrpSetup } from "@/server/auth";
import { endSessions, rotateCredentialStamp } from "@/server/credentials";
import { all, one, run, tx } from "@/server/db";
import { resetMfa } from "@/server/mfa";
import { removeAllPasskeys } from "@/server/passkeys";
import { HttpError, accountById, appUrl, body, clientIp, json, logActivity, noContent, route, sha256hex, type UserRow } from "@/server/http";
import { sendMail } from "@/server/mail";
import { msg } from "@openpassword/core";

function byToken(token: string) {
  const u = one<UserRow>("SELECT * FROM users WHERE recovery_token_hash = ? AND state = 'recovery'", sha256hex(token));
  if (!u || !u.recovery_started_at || Date.now() - u.recovery_started_at > 7 * 864e5) {
    throw new HttpError(404, "not_found", msg("This recovery link is invalid or has expired. Ask your administrator to start recovery again."));
  }
  return u;
}

/** Account recovery, step 2: shows who is being recovered. */
export const GET = route(async (req) => {
  throttle(`recovery:${clientIp(req)}`, 30);
  const u = byToken(new URL(req.url).searchParams.get("token") ?? "");
  return json({ email: u.email, name: u.name, accountName: accountById(u.account_id)?.name ?? "" });
});

/**
 * The person sets a new password. Their browser created a new Secret Key and new keys; old vault keys
 * are re-shared to the new public key when an administrator completes recovery.
 */
export const POST = route(async (req) => {
  throttle(`recovery:${clientIp(req)}`, 30);
  const b = await body<{ token: string; salt: string; iterations: number; verifier: string; keyset: Keyset }>(req);
  const u = byToken(String(b.token ?? ""));
  validateSrpSetup(b);
  const keyset = validateKeyset(b.keyset);
  tx(() => {
    run(
      `UPDATE users SET salt = ?, iterations = ?, srp_verifier = ?, keyset = ?, state = 'recovery_pending', recovery_token_hash = NULL,
              mfa_secret = NULL, mfa_enabled_at = NULL, mfa_recovery = '[]', auth_method = 'password' WHERE id = ?`,
      b.salt, b.iterations, b.verifier.toLowerCase(), JSON.stringify(keyset), u.id,
    );
    // Old devices can't open the new keys.
    run("DELETE FROM devices WHERE user_id = ?", u.id);
    // Two-factor is reset with the keys (security keys and the app's replay counter too), devices still signed in are
    // told to sign in again with the new details, and the old credential stamp is retired.
    resetMfa(u.id);
    // the account key is new: what passkeys wrapped no longer opens anything
    removeAllPasskeys(u.id);
    endSessions("user_id = ?", [u.id], "recovered", true);
    rotateCredentialStamp(u.id, "recovery");
  });
  logActivity(req, u.account_id, u.id, "recovery.keys_created", { type: "user", id: u.id });
  const admins = all<{ email: string }>("SELECT email FROM users WHERE account_id = ? AND role IN ('owner','admin') AND state = 'active' AND kind = 'person'", u.account_id);
  for (const a of admins) {
    void sendMail({
      to: a.email,
      subject: `Finish recovering ${u.name}'s account`,
      title: "Account recovery is ready to complete",
      paragraphs: [`${u.name} (${u.email}) created a new account password. Complete recovery in the admin console to restore their access to vaults.`],
      action: { label: "Open People", url: `${appUrl(req)}/admin/people` },
    });
  }
  return noContent();
});
