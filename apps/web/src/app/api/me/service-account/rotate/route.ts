import type { EncBlob, SrpProof } from "@openpassword/core";
import { requireProof, requireUser, throttle } from "@/server/auth";
import { HttpError, body, json, logActivity, route } from "@/server/http";
import { rotateOwnCredentials } from "@/server/service-accounts";
import { msg } from "@openpassword/core";

/**
 * A service account replaces its own token (`opw service-account rotate`): proven with the current one, it keeps its
 * keys and re-wraps the account key with a new password and Secret Key. Every session ends, this one included.
 */
export const POST = route(async (req) => {
  const { user, account } = requireUser(req, { active: true, provisioner: true });
  if (user.kind !== "service") throw new HttpError(403, "not_service", msg("Only service accounts rotate their token this way."));
  throttle(`sa-self-rotate:${user.id}`, 10, 3600_000);
  const b = await body<{ proof: SrpProof; salt: string; iterations: number; verifier: string; encSymKey: EncBlob }>(req, 20_000);
  await requireProof(user, b.proof);
  rotateOwnCredentials(user, b);
  logActivity(req, account.id, user.id, "service_account.rotate_self", { type: "user", id: user.id }, { name: user.name });
  return json({ expiresAt: user.token_expires_at ?? null });
});
