import { requireAdmin } from "@/server/auth";
import { one, run } from "@/server/db";
import { HttpError, body, json, logActivity, newId, route } from "@/server/http";
import { MAX_TOKENS, newScimToken, toScimTokenInfo, type ScimTokenRow } from "@/server/scim";

/** Create a SCIM bearer token (expiry in days, or null). Returned once; only its hash is stored. */
export const POST = route(async (req) => {
  const { user, account } = requireAdmin(req);
  const b = await body<{ expiresInDays?: number | null }>(req, 10_000);
  const days = b.expiresInDays;
  if (days !== null && days !== undefined && (!Number.isInteger(days) || days < 1 || days > 730)) throw new HttpError(400, "invalid", "Expiry must be 1–730 days, or none");
  const now = Date.now();
  const active = one<{ n: number }>("SELECT COUNT(*) n FROM scim_tokens WHERE account_id = ? AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at > ?)", account.id, now)!.n;
  if (active >= MAX_TOKENS) throw new HttpError(400, "too_many", `An account can have up to ${MAX_TOKENS} active SCIM tokens`);
  const { token, hash } = newScimToken();
  const id = newId();
  const expiresAt = days ? now + days * 864e5 : null;
  run("INSERT INTO scim_tokens (id, account_id, token_hash, created_by, created_at, expires_at) VALUES (?,?,?,?,?,?)", id, account.id, hash, user.id, now, expiresAt);
  logActivity(req, account.id, user.id, "scim.token_create", { type: "scim_token", id }, { expiresAt });
  const row = one<ScimTokenRow>("SELECT * FROM scim_tokens WHERE id = ?", id)!;
  return json({ ...toScimTokenInfo({ ...row, creator: user.name }), token });
});
