import type { Keyset, ServiceAccountInfo } from "@openpassword/core";
import { PROVISIONER_ROLE } from "@openpassword/core/scim";
import { normalizeEmail, requireAdmin, validateKeyset, validateSrpSetup } from "@/server/auth";
import { all, one, run } from "@/server/db";
import { HttpError, body, json, logActivity, need, newId, route } from "@/server/http";
import { msg } from "@openpassword/core";

const list = (accountId: string, id?: string) =>
  all<{ id: string; name: string; email: string; created_at: number; last_auth_at: number | null; vaults: number }>(
    `SELECT u.id, u.name, u.email, u.created_at, u.last_auth_at, (SELECT COUNT(*) FROM vault_access a WHERE a.user_id = u.id) vaults
       FROM users u WHERE u.account_id = ? AND u.kind = 'service' AND ${id ? "1" : "u.role != 'provisioner'"} ${id ? "AND u.id = ?" : ""} ORDER BY u.created_at DESC`,
    ...(id ? [accountId, id] : [accountId]),
  ).map<ServiceAccountInfo>((r) => ({ id: r.id, name: r.name, email: r.email, createdAt: r.created_at, lastAuthAt: r.last_auth_at, vaults: r.vaults }));

export const GET = route(async (req) => json(list(requireAdmin(req).account.id)));

/**
 * Service accounts are non-human members for the CLI and automation. The admin's browser creates their
 * keys (like a sign-up) and shows the resulting token once; vault access is granted like for a person.
 */
export const POST = route(async (req) => {
  const { user, account } = requireAdmin(req);
  const b = await body<{ name: string; email: string; salt: string; iterations: number; verifier: string; keyset: Keyset; role?: string }>(req);
  // "provisioner" is the SCIM bridge: it holds group keys, so only owners create one (docs/scim.md)
  const role = b.role === PROVISIONER_ROLE ? PROVISIONER_ROLE : "member";
  if (role === PROVISIONER_ROLE && user.role !== "owner") throw new HttpError(403, "forbidden", msg("Only owners can create the SCIM bridge account"));
  validateSrpSetup(b);
  const email = normalizeEmail(b.email);
  if (one("SELECT 1 FROM users WHERE email = ?", email)) throw new HttpError(409, "exists", "Service account exists");
  const id = newId();
  run(
    `INSERT INTO users (id, account_id, email, name, avatar_color, role, state, kind, salt, iterations, srp_verifier, keyset, created_at)
     VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)`,
    id, account.id, email, String(need(b.name, "name")).slice(0, 80), "#6b7280", role, "active", "service",
    b.salt, b.iterations, b.verifier.toLowerCase(), JSON.stringify(validateKeyset(b.keyset)), Date.now(),
  );
  logActivity(req, account.id, user.id, "service_account.create", { type: "user", id }, { name: b.name, ...(role === PROVISIONER_ROLE ? { role } : {}) });
  return json(list(account.id, id)[0]);
});
