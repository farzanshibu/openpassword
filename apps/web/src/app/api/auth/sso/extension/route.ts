import crypto from "node:crypto";
import { createSession, deviceLabel, sessionInfo, throttle } from "@/server/auth";
import { one } from "@/server/db";
import { HttpError, accountById, body, clientIp, json, logActivity, route, type UserRow } from "@/server/http";
import { SSO_EXTENSION_COOKIE, extensionCookie, openCookie, readCookie, ssoForAccountId } from "@/server/sso";
import { msg } from "@openpassword/core";

/** handoffs already redeemed (until they'd have expired anyway); one server instance, like the SRP handshakes */
const used = new Map<string, number>();

/**
 * The browser extension collects the session for a single sign-on it started (start?client=extension): it needs both
 * the handoff cookie the callback set in this browser and the secret whose hash it sent at the start. Single use.
 */
export const POST = route(async (req) => {
  throttle(`sso-ext:${clientIp(req)}`, 30);
  const expired = () => new HttpError(401, "expired", msg("Your single sign-on session expired. Start again from the extension."));
  const h = openCookie<{ userId?: string; challenge?: string; id?: string; exp: number }>(readCookie(req, SSO_EXTENSION_COOKIE));
  if (!h?.userId || !h.challenge || !h.id) throw expired();
  const b = await body<{ verifier?: unknown; deviceName?: unknown }>(req, 2_000);
  const given = crypto.createHash("sha256").update(String(b.verifier ?? "")).digest("base64url");
  if (given.length !== h.challenge.length || !crypto.timingSafeEqual(Buffer.from(given), Buffer.from(h.challenge))) throw expired();
  const now = Date.now();
  for (const [id, exp] of used) if (exp < now) used.delete(id);
  if (used.has(h.id)) throw expired();
  used.set(h.id, h.exp);
  const user = one<UserRow>("SELECT * FROM users WHERE id = ? AND auth_method = 'sso'", h.userId);
  if (!user || (user.state !== "active" && user.state !== "invited") || !ssoForAccountId(user.account_id).enabled) throw expired();
  const device = deviceLabel(req, typeof b.deviceName === "string" ? b.deviceName : undefined);
  const token = createSession(req, user.id, device);
  logActivity(req, user.account_id, user.id, "signin", { type: "user", id: user.id }, { method: "sso", device });
  return json(sessionInfo(token, user, accountById(user.account_id)!), { headers: { "set-cookie": extensionCookie(req, "", 0) } });
});
