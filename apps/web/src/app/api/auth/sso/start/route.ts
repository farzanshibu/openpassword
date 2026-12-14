import crypto from "node:crypto";
import { normalizeEmail, throttle } from "@/server/auth";
import { one } from "@/server/db";
import { HttpError, appUrl, clientIp, sha256hex, type UserRow, route } from "@/server/http";
import { logger } from "@/server/log";
import { SSO_STATE_COOKIE, discover, pkce, sealCookie, setCookie, ssoErrorRedirect, ssoForAccountId, type SsoState } from "@/server/sso";

/** Starts single sign-on: redirects the browser to the account's identity provider. */
export const GET = route(async (req) => {
  try {
    throttle(`sso:${clientIp(req)}`, 30);
    const q = new URL(req.url).searchParams;
    const email = normalizeEmail(q.get("email"));
    const inviteToken = q.get("invite") ?? undefined;
    // The browser extension signs in with a tab here and collects its session afterwards (see ../extension).
    const extensionChallenge = q.get("client") === "extension" ? (q.get("challenge") ?? "") : undefined;
    if (extensionChallenge !== undefined && (inviteToken || !/^[A-Za-z0-9_-]{43}$/.test(extensionChallenge))) return ssoErrorRedirect(req, "Start single sign-on again from the OpenPassword extension.");
    let accountId: string;
    let mode: SsoState["mode"];
    if (inviteToken) {
      const inv = one<{ account_id: string; email: string; accepted_at: number | null }>("SELECT * FROM invitations WHERE token_hash = ?", sha256hex(inviteToken));
      if (!inv || inv.accepted_at || inv.email !== email) return ssoErrorRedirect(req, "This invitation is no longer valid.", "/signup");
      accountId = inv.account_id;
      mode = "signup";
    } else {
      const user = one<UserRow>("SELECT * FROM users WHERE email = ?", email);
      if (!user || user.auth_method !== "sso") return ssoErrorRedirect(req, "Single sign-on isn't set up for that email address. Sign in with your password instead.");
      accountId = user.account_id;
      mode = "signin";
    }
    const cfg = ssoForAccountId(accountId);
    if (!cfg.enabled || !cfg.issuer || !cfg.clientId) return ssoErrorRedirect(req, "Single sign-on is turned off for this account.");
    const { doc } = await discover(cfg.issuer);
    const { verifier, challenge } = pkce();
    const st: SsoState = { state: crypto.randomBytes(16).toString("base64url"), nonce: crypto.randomBytes(16).toString("base64url"), verifier, email, accountId, mode, inviteToken, extensionChallenge };
    const auth = new URL(doc.authorization_endpoint);
    auth.search = new URLSearchParams({
      response_type: "code",
      client_id: cfg.clientId,
      redirect_uri: `${appUrl(req)}/api/auth/sso/callback`,
      scope: "openid email profile",
      state: st.state,
      nonce: st.nonce,
      code_challenge: challenge,
      code_challenge_method: "S256",
      login_hint: email,
    }).toString();
    return new Response(null, { status: 302, headers: { location: auth.toString(), "set-cookie": setCookie(req, SSO_STATE_COOKIE, sealCookie(st, 10 * 60_000), 600) } });
  } catch (e) {
    if (!(e instanceof HttpError)) logger.warn("single sign-on start failed", { err: e });
    return ssoErrorRedirect(req, e instanceof HttpError ? e.message : "Couldn't start single sign-on.");
  }
});
