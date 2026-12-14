import type { SrpProof } from "@openpassword/core";
import { checkTotp, newRecoveryCodes, requireProof, requireUser, throttle } from "@/server/auth";
import { run } from "@/server/db";
import { HttpError, body, json, logActivity, route } from "@/server/http";
import { msg } from "@openpassword/core";

/** New two-factor recovery codes, confirmed with an app code — or the account password (accounts with only security keys). */
export const POST = route(async (req) => {
  const { user, account } = requireUser(req, { mfaExempt: true });
  throttle(`mfa-codes:${user.id}`, 10);
  const b = await body<{ code?: string; proof?: SrpProof }>(req);
  if (!user.mfa_enabled_at) throw new HttpError(400, "not_enabled", msg("Two-factor authentication is off."));
  if (b.proof) await requireProof(user, b.proof);
  else if (!(await checkTotp(user, String(b.code ?? "")))) throw new HttpError(400, "bad_code", msg("That code isn't right."));
  const codes = newRecoveryCodes();
  run("UPDATE users SET mfa_recovery = ? WHERE id = ?", JSON.stringify(codes.hashed), user.id);
  logActivity(req, account.id, user.id, "mfa.recovery_codes", { type: "user", id: user.id });
  return json({ recoveryCodes: codes.plain });
});
