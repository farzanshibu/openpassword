import type { DuoConfig } from "@openpassword/core";
import { requireAdmin } from "@/server/auth";
import { run } from "@/server/db";
import { duoHealthCheck, duoOf, duoRedirectUri, normalizeApiHost, type StoredDuo } from "@/server/duo";
import { HttpError, body, json, logActivity, route, sealSecret } from "@/server/http";
import { msg } from "@openpassword/core";

const view = (req: Request, d: StoredDuo): DuoConfig => ({ enabled: d.enabled, clientId: d.clientId, apiHost: d.apiHost, hasClientSecret: !!d.clientSecretSealed, redirectUri: duoRedirectUri(req) });

export const GET = route(async (req) => json(view(req, duoOf(requireAdmin(req).account.id))));

/** Turning Duo on (or changing it while on) first checks the settings with Duo, so a typo can't lock everyone out. */
export const PUT = route(async (req) => {
  const { user, account } = requireAdmin(req);
  if (user.role !== "owner") throw new HttpError(403, "forbidden", msg("Only owners can change Duo"));
  const b = await body<Partial<DuoConfig>>(req);
  const cur = duoOf(account.id);
  const next: StoredDuo = {
    enabled: typeof b.enabled === "boolean" ? b.enabled : cur.enabled,
    clientId: typeof b.clientId === "string" ? b.clientId.trim() : cur.clientId,
    apiHost: typeof b.apiHost === "string" ? (b.apiHost.trim() ? normalizeApiHost(b.apiHost) : "") : cur.apiHost,
    clientSecretSealed: cur.clientSecretSealed,
  };
  if (next.clientId && !/^[A-Za-z0-9]{20}$/.test(next.clientId)) throw new HttpError(400, "invalid", msg("The client ID is 20 letters and digits"));
  if (typeof b.clientSecret === "string") {
    const s = b.clientSecret.trim();
    if (s && s.length !== 40) throw new HttpError(400, "invalid", msg("The client secret is 40 characters"));
    next.clientSecretSealed = s ? sealSecret(s) : undefined;
  }
  if (next.enabled) {
    if (!next.clientId || !next.clientSecretSealed || !next.apiHost) throw new HttpError(400, "invalid", msg("Add the client ID, client secret and API hostname before turning on Duo"));
    await duoHealthCheck(next);
  }
  run("UPDATE accounts SET duo = ? WHERE id = ?", JSON.stringify(next), account.id);
  // prompts started under the old settings can't finish
  run("DELETE FROM duo_transactions WHERE user_id IN (SELECT id FROM users WHERE account_id = ?)", account.id);
  logActivity(req, account.id, user.id, "duo.update", { type: "account", id: account.id }, { enabled: next.enabled, apiHost: next.apiHost });
  return json(view(req, next));
});
