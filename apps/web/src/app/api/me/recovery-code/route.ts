import type { EncBlob, SrpProof } from "@openpassword/core";
import { requireProof, requireUser, throttle } from "@/server/auth";
import { one, run } from "@/server/db";
import { HttpError, appUrl, body, json, logActivity, noContent, route } from "@/server/http";
import { sendMail } from "@/server/mail";
import { DELAY_CHOICES, recoveryCodeStatus, recoveryCodesAllowed } from "@/server/recovery-code";
import { refuseServiceAccount } from "@/server/service-accounts";
import { msg } from "@openpassword/core";

const blob = (b: EncBlob | undefined): EncBlob => {
  if (!b || typeof b.iv !== "string" || typeof b.ct !== "string" || b.ct.length > 1000) throw new HttpError(400, "invalid", msg("Invalid request"));
  return { iv: b.iv, ct: b.ct };
};

export const GET = route(async (req) => {
  const { user, account } = requireUser(req, { mfaExempt: true });
  return json({ available: recoveryCodesAllowed(user, account), code: recoveryCodeStatus(user.id) });
});

/** Create or replace the recovery code. Needs the account password, since it's a new way into the account. */
export const PUT = route(async (req) => {
  const { user, account } = requireUser(req, { mfaExempt: true });
  refuseServiceAccount(user);
  if (!recoveryCodesAllowed(user, account)) throw new HttpError(403, "not_available", msg("Recovery codes are for individual and family accounts. In a team account, ask an administrator to recover your account."));
  throttle(`rc-set:${user.id}`, 10, 3600_000);
  const b = await body<{ proof: SrpProof; codeId: string; verifier: string; encSymKey: EncBlob; encCodeBackup: EncBlob; delayHours: number }>(req);
  await requireProof(user, b.proof);
  if (typeof b.codeId !== "string" || !/^[A-Za-z0-9_-]{22}$/.test(b.codeId)) throw new HttpError(400, "invalid", msg("Invalid recovery code"));
  if (typeof b.verifier !== "string" || !/^[0-9a-f]{64,1100}$/i.test(b.verifier)) throw new HttpError(400, "invalid", "Invalid verifier");
  const delay = DELAY_CHOICES.includes(Number(b.delayHours)) ? Number(b.delayHours) : 0;
  const existed = !!one("SELECT 1 FROM recovery_codes WHERE user_id = ?", user.id);
  run(
    `INSERT INTO recovery_codes (user_id, code_id, srp_verifier, enc_sym_key, enc_code_backup, delay_hours, created_at)
     VALUES (?,?,?,?,?,?,?)
     ON CONFLICT(user_id) DO UPDATE SET code_id = excluded.code_id, srp_verifier = excluded.srp_verifier, enc_sym_key = excluded.enc_sym_key,
       enc_code_backup = excluded.enc_code_backup, delay_hours = excluded.delay_hours, created_at = excluded.created_at, last_used_at = NULL, aborted_at = NULL`,
    user.id, b.codeId, b.verifier.toLowerCase(), JSON.stringify(blob(b.encSymKey)), JSON.stringify(blob(b.encCodeBackup)), delay, Date.now(),
  );
  // a recovery in progress with the old code can't continue
  run("UPDATE recovery_code_attempts SET stage = 'aborted', token_hash = NULL, srp = NULL WHERE user_id = ? AND stage NOT IN ('done','aborted')", user.id);
  logActivity(req, account.id, user.id, existed ? "recovery_code.replace" : "recovery_code.create", { type: "user", id: user.id }, { delayHours: delay });
  void sendMail({
    to: user.email,
    subject: existed ? "Your OpenPassword recovery code was replaced" : "You created an OpenPassword recovery code",
    title: existed ? "Recovery code replaced" : "Recovery code created",
    paragraphs: [
      existed ? "A new recovery code was just created for your account. The old one no longer works." : "A recovery code was just created for your account. With it and access to this email address you can reset your password and Secret Key if you lose them.",
      "Keep it somewhere safe and offline. If you didn't do this, change your account password right away.",
    ],
    action: { label: "Open OpenPassword", url: `${appUrl(req)}/app` },
  });
  return json(recoveryCodeStatus(user.id));
});

export const DELETE = route(async (req) => {
  const { user, account } = requireUser(req, { mfaExempt: true });
  const b = await body<{ proof: SrpProof }>(req);
  await requireProof(user, b.proof);
  run("DELETE FROM recovery_codes WHERE user_id = ?", user.id);
  run("UPDATE recovery_code_attempts SET stage = 'aborted', token_hash = NULL, srp = NULL WHERE user_id = ? AND stage NOT IN ('done','aborted')", user.id);
  logActivity(req, account.id, user.id, "recovery_code.delete", { type: "user", id: user.id });
  return noContent();
});
