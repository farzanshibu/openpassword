import { createSession, deviceLabel, sessionCookie } from "@/server/auth";
import { one } from "@/server/db";
import { HttpError, appUrl, logActivity, newId, type UserRow, route } from "@/server/http";
import { logger } from "@/server/log";
import { SSO_SIGNUP_COOKIE, SSO_STATE_COOKIE, exchangeCode, extensionCookie, openCookie, readCookie, sealCookie, setCookie, ssoErrorRedirect, ssoForAccountId, type SsoState } from "@/server/sso";

/** The identity provider redirects here with an authorization code. */
export const GET = route(async (req) => {
  try {
    const q = new URL(req.url).searchParams;
    if (q.get("error")) return ssoErrorRedirect(req, q.get("error_description") ?? "Sign-in was cancelled at your identity provider.");
    const st = openCookie<SsoState>(readCookie(req, SSO_STATE_COOKIE));
    if (!st || st.state !== q.get("state") || !q.get("code")) return ssoErrorRedirect(req, "This sign-in attempt expired. Try again.");
    const cfg = ssoForAccountId(st.accountId);
    const claims = await exchangeCode(cfg, `${appUrl(req)}/api/auth/sso/callback`, q.get("code")!, st);
    if (claims.email !== st.email) return ssoErrorRedirect(req, `You signed in to your identity provider as ${claims.email}, not ${st.email}.`);
    const clearState = `${SSO_STATE_COOKIE}=; Path=/; Max-Age=0`;
    if (st.mode === "signup") {
      const pending = sealCookie({ email: st.email, accountId: st.accountId, inviteToken: st.inviteToken, name: claims.name ?? st.email.split("@")[0] }, 15 * 60_000);
      const h = new Headers({ location: "/sso?mode=signup" });
      h.append("set-cookie", clearState);
      h.append("set-cookie", setCookie(req, SSO_SIGNUP_COOKIE, pending, 900));
      return new Response(null, { status: 302, headers: h });
    }
    const user = one<UserRow>("SELECT * FROM users WHERE email = ? AND auth_method = 'sso'", st.email);
    if (!user || (user.state !== "active" && user.state !== "invited")) return ssoErrorRedirect(req, "Your account can't sign in right now. Contact your administrator.");
    if (st.extensionChallenge) {
      // No session yet and nothing secret in the URL: the extension that holds the matching secret collects it with
      // this HttpOnly cookie, so the sign-in only works in the browser that did it.
      const handoff = sealCookie({ userId: user.id, challenge: st.extensionChallenge, id: newId() }, 2 * 60_000);
      const h = new Headers({ location: "/sso?mode=extension" });
      h.append("set-cookie", clearState);
      h.append("set-cookie", extensionCookie(req, handoff, 120));
      return new Response(null, { status: 302, headers: h });
    }
    const token = createSession(req, user.id, deviceLabel(req));
    logActivity(req, user.account_id, user.id, "signin", { type: "user", id: user.id }, { method: "sso", device: deviceLabel(req) });
    const h = new Headers({ location: "/sso?mode=signin" });
    h.append("set-cookie", clearState);
    h.append("set-cookie", sessionCookie(token, req));
    return new Response(null, { status: 302, headers: h });
  } catch (e) {
    if (!(e instanceof HttpError)) logger.warn("single sign-on callback failed", { err: e });
    return ssoErrorRedirect(req, e instanceof HttpError ? e.message : "Single sign-on failed.");
  }
});
