import { requireUser, throttle } from "@/server/auth";
import { one } from "@/server/db";
import { body, json, route } from "@/server/http";
import type { RecoveryCodeRow } from "@/server/recovery-code";

/**
 * "Test my recovery code": the signed-in person's device sends the code's public id (not the code). When it matches,
 * it gets back the wrapped account key to check that the code really opens it.
 */
export const POST = route(async (req) => {
  const { user } = requireUser(req);
  throttle(`recovery-test:${user.id}`, 10);
  const b = await body<{ codeId?: string }>(req);
  const r = one<RecoveryCodeRow>("SELECT * FROM recovery_codes WHERE user_id = ?", user.id);
  if (!r || r.code_id !== String(b.codeId ?? "")) return json({ ok: false });
  return json({ ok: true, encSymKey: JSON.parse(r.enc_sym_key) });
});
