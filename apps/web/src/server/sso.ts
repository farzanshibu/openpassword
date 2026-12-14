import "server-only";
import crypto from "node:crypto";
import { createRemoteJWKSet, jwtVerify, type JWTVerifyGetKey } from "jose";
import type { SsoConfig } from "@openpassword/core";
import { one } from "./db";
import { HttpError, openSecret, serverSecret, type AccountRow } from "./http";
import { msg } from "@openpassword/core";

export interface StoredSso extends Omit<SsoConfig, "clientSecret" | "hasClientSecret"> {
  clientSecretSealed?: string;
}

export function ssoOf(account: Pick<AccountRow, "sso">): StoredSso {
  const v = JSON.parse(account.sso || "{}") as Partial<StoredSso>;
  return { enabled: !!v.enabled, issuer: v.issuer ?? "", clientId: v.clientId ?? "", enforce: !!v.enforce, buttonLabel: v.buttonLabel || "Sign in with SSO", clientSecretSealed: v.clientSecretSealed };
}

export function ssoForAccountId(accountId: string): StoredSso {
  const a = one<AccountRow>("SELECT * FROM accounts WHERE id = ?", accountId);
  if (!a) throw new HttpError(404, "not_found", msg("Account not found"));
  return ssoOf(a);
}

interface Discovery {
  issuer: string;
  authorization_endpoint: string;
  token_endpoint: string;
  jwks_uri: string;
}

const discoveryCache = new Map<string, { at: number; doc: Discovery; jwks: JWTVerifyGetKey }>();

export async function discover(issuer: string) {
  const hit = discoveryCache.get(issuer);
  if (hit && Date.now() - hit.at < 3_600_000) return hit;
  const res = await fetch(`${issuer.replace(/\/$/, "")}/.well-known/openid-configuration`, { signal: AbortSignal.timeout(8000) });
  if (!res.ok) throw new HttpError(502, "sso_discovery", `Couldn't load the identity provider's configuration (${res.status})`);
  const doc = (await res.json()) as Discovery;
  if (!doc.authorization_endpoint || !doc.token_endpoint || !doc.jwks_uri) throw new HttpError(502, "sso_discovery", msg("The identity provider's configuration is incomplete"));
  const entry = { at: Date.now(), doc, jwks: createRemoteJWKSet(new URL(doc.jwks_uri)) };
  discoveryCache.set(issuer, entry);
  return entry;
}

// ───────────────────────────── signed state cookie ─────────────────────────────

export const SSO_STATE_COOKIE = "opw_sso";
export const SSO_SIGNUP_COOKIE = "opw_sso_signup";
/** The browser extension's one-time handoff, set by the callback and redeemed at /api/auth/sso/extension. */
export const SSO_EXTENSION_COOKIE = "opw_sso_ext";

/** Only /api/auth/sso/extension ever receives it. */
export function extensionCookie(req: Request, value: string, maxAge: number) {
  const secure = new URL(req.url).protocol === "https:" ? "; Secure" : "";
  return `${SSO_EXTENSION_COOKIE}=${encodeURIComponent(value)}; Path=/api/auth/sso/extension; HttpOnly; SameSite=Lax; Max-Age=${maxAge}${secure}`;
}

const sign = (payload: string) => crypto.createHmac("sha256", serverSecret()).update(payload).digest("base64url");

export function sealCookie(data: object, ttlMs: number): string {
  const payload = Buffer.from(JSON.stringify({ ...data, exp: Date.now() + ttlMs })).toString("base64url");
  return `${payload}.${sign(payload)}`;
}

export function openCookie<T>(value: string | undefined | null): T | null {
  if (!value) return null;
  const [payload, mac] = value.split(".");
  if (!payload || !mac) return null;
  const expected = sign(payload);
  if (mac.length !== expected.length || !crypto.timingSafeEqual(Buffer.from(mac), Buffer.from(expected))) return null;
  const data = JSON.parse(Buffer.from(payload, "base64url").toString()) as T & { exp: number };
  return data.exp > Date.now() ? data : null;
}

export function readCookie(req: Request, name: string): string | null {
  const m = (req.headers.get("cookie") ?? "").match(new RegExp(`(?:^|;\\s*)${name}=([^;]+)`));
  return m ? decodeURIComponent(m[1]) : null;
}

export function setCookie(req: Request, name: string, value: string, maxAge: number) {
  const secure = new URL(req.url).protocol === "https:" ? "; Secure" : "";
  return `${name}=${encodeURIComponent(value)}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${maxAge}${secure}`;
}

export interface SsoState {
  state: string;
  nonce: string;
  verifier: string;
  email: string;
  accountId: string;
  mode: "signin" | "signup";
  inviteToken?: string;
  /** started by the browser extension: SHA-256 (base64url) of a secret only that extension holds */
  extensionChallenge?: string;
}

export function pkce() {
  const verifier = crypto.randomBytes(32).toString("base64url");
  const challenge = crypto.createHash("sha256").update(verifier).digest("base64url");
  return { verifier, challenge };
}

export async function exchangeCode(cfg: StoredSso, redirectUri: string, code: string, st: SsoState): Promise<{ email: string; name: string | null; subject: string }> {
  const { doc, jwks } = await discover(cfg.issuer);
  const body = new URLSearchParams({
    grant_type: "authorization_code",
    code,
    redirect_uri: redirectUri,
    client_id: cfg.clientId,
    code_verifier: st.verifier,
  });
  if (cfg.clientSecretSealed) body.set("client_secret", openSecret(cfg.clientSecretSealed));
  const res = await fetch(doc.token_endpoint, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded", accept: "application/json" },
    body,
    signal: AbortSignal.timeout(10_000),
  });
  if (!res.ok) throw new HttpError(401, "sso_token", `The identity provider rejected the sign-in (${res.status})`);
  const tok = (await res.json()) as { id_token?: string };
  if (!tok.id_token) throw new HttpError(401, "sso_token", msg("The identity provider didn't return an ID token"));
  const { payload } = await jwtVerify(tok.id_token, jwks, { issuer: doc.issuer, audience: cfg.clientId }).catch(() => {
    throw new HttpError(401, "sso_token", msg("The identity provider's ID token couldn't be verified"));
  });
  if (payload.nonce !== st.nonce) throw new HttpError(401, "sso_nonce", "Sign-in response didn't match this request");
  const email = String(payload.email ?? "").toLowerCase();
  if (!email || payload.email_verified === false) throw new HttpError(401, "sso_email", msg("Your identity provider didn't share a verified email address"));
  return { email, name: typeof payload.name === "string" ? payload.name : null, subject: String(payload.sub) };
}

/** Browser-navigation endpoints report errors by redirecting back to sign-in with a message. */
export function ssoErrorRedirect(req: Request, message: string, to = "/signin") {
  const u = new URL(to, new URL(req.url).origin);
  u.searchParams.set("sso_error", message);
  return new Response(null, { status: 302, headers: { location: u.pathname + u.search, "set-cookie": `${SSO_STATE_COOKIE}=; Path=/; Max-Age=0` } });
}
