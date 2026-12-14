import type { Keyset } from "@openpassword/core";
import { PROVISIONER_ROLE } from "@openpassword/core/scim";
import { normalizeEmail, requireAdmin, validateKeyset, validateSrpSetup } from "@/server/auth";
import { one, run } from "@/server/db";
import { HttpError, body, json, logActivity, need, newId, route } from "@/server/http";
import { listServiceAccounts, parseExpiry } from "@/server/service-accounts";
import { msg } from "@openpassword/core";

export const GET = route(async (req) => json(listServiceAccounts(requireAdmin(req).account.id)));

/**
 * Service accounts are non-human members for the CLI and automation. The admin's browser creates their
 * keys (like a sign-up) and shows the resulting token once; vault access is granted like for a person.
 */
export const POST = route(async (req) => {
  const { user, account } = requireAdmin(req);
  const b = await body<{ name: string; email: string; salt: string; iterations: number; verifier: string; keyset: Keyset; role?: string; expiresAt?: number | null }>(req);
  // "provisioner" is the SCIM bridge: it holds group keys, so only owners create one (docs/scim.md)
  const role = b.role === PROVISIONER_ROLE ? PROVISIONER_ROLE : "member";
  if (role === PROVISIONER_ROLE && user.role !== "owner") throw new HttpError(403, "forbidden", msg("Only owners can create the SCIM bridge account"));
  validateSrpSetup(b);
  const expiresAt = parseExpiry(b.expiresAt);
  const email = normalizeEmail(b.email);
  if (one("SELECT 1 FROM users WHERE email = ?", email)) throw new HttpError(409, "exists", "Service account exists");
  const id = newId();
  run(
    `INSERT INTO users (id, account_id, email, name, avatar_color, role, state, kind, salt, iterations, srp_verifier, keyset, created_at, token_expires_at)
     VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
    id, account.id, email, String(need(b.name, "name")).slice(0, 80), "#6b7280", role, "active", "service",
    b.salt, b.iterations, b.verifier.toLowerCase(), JSON.stringify(validateKeyset(b.keyset)), Date.now(), expiresAt,
  );
  logActivity(req, account.id, user.id, "service_account.create", { type: "user", id }, { name: b.name, ...(role === PROVISIONER_ROLE ? { role } : {}), ...(expiresAt ? { expiresAt } : {}) });
  return json(listServiceAccounts(account.id, id)[0]);
});
