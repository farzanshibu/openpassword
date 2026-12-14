import { requireAdmin } from "@/server/auth";
import { HttpError, json, route } from "@/server/http";
import { discover, ssoOf } from "@/server/sso";
import { msg } from "@openpassword/core";

/** Checks that the identity provider's discovery document loads. */
export const POST = route(async (req) => {
  const { account } = requireAdmin(req);
  const s = ssoOf(account);
  if (!s.issuer) throw new HttpError(400, "invalid", msg("Add the issuer URL first"));
  const { doc } = await discover(s.issuer);
  return json({ ok: true, issuer: doc.issuer, authorizationEndpoint: doc.authorization_endpoint });
});
