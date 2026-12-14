import type { SsoConfig } from "@openpassword/core";
import { requireAdmin } from "@/server/auth";
import { run } from "@/server/db";
import { HttpError, appUrl, body, json, logActivity, route, sealSecret } from "@/server/http";
import { ssoOf } from "@/server/sso";
import { msg } from "@openpassword/core";

function view(req: Request, account: Parameters<typeof ssoOf>[0]) {
  const s = ssoOf(account);
  return { enabled: s.enabled, issuer: s.issuer, clientId: s.clientId, enforce: s.enforce, buttonLabel: s.buttonLabel, hasClientSecret: !!s.clientSecretSealed, redirectUri: `${appUrl(req)}/api/auth/sso/callback` };
}

export const GET = route(async (req) => json(view(req, requireAdmin(req).account)));

export const PUT = route(async (req) => {
  const { user, account } = requireAdmin(req);
  if (user.role !== "owner") throw new HttpError(403, "forbidden", msg("Only owners can change single sign-on"));
  const b = await body<Partial<SsoConfig>>(req);
  const cur = ssoOf(account);
  const next = {
    enabled: typeof b.enabled === "boolean" ? b.enabled : cur.enabled,
    issuer: typeof b.issuer === "string" ? b.issuer.trim().replace(/\/$/, "") : cur.issuer,
    clientId: typeof b.clientId === "string" ? b.clientId.trim() : cur.clientId,
    enforce: typeof b.enforce === "boolean" ? b.enforce : cur.enforce,
    buttonLabel: typeof b.buttonLabel === "string" && b.buttonLabel.trim() ? b.buttonLabel.trim().slice(0, 40) : cur.buttonLabel,
    clientSecretSealed: typeof b.clientSecret === "string" ? (b.clientSecret ? sealSecret(b.clientSecret) : undefined) : cur.clientSecretSealed,
  };
  if (next.issuer && !/^https?:\/\/[^\s]+$/.test(next.issuer)) throw new HttpError(400, "invalid", msg("Enter the issuer URL of your identity provider"));
  if (next.enabled && (!next.issuer || !next.clientId)) throw new HttpError(400, "invalid", msg("Add the issuer URL and client ID before turning on single sign-on"));
  run("UPDATE accounts SET sso = ? WHERE id = ?", JSON.stringify(next), account.id);
  logActivity(req, account.id, user.id, "sso.update", { type: "account", id: account.id }, { enabled: next.enabled, enforce: next.enforce });
  return json(view(req, { sso: JSON.stringify(next) }));
});
