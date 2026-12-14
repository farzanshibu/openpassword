import "server-only";
import crypto from "node:crypto";
import { SignJWT, jwtVerify } from "jose";
import { one, run } from "./db";
import { HttpError, appUrl, openSecret, sha256hex, userById, type UserRow } from "./http";
import { logger } from "./log";
import { msg } from "@openpassword/core";

/**
 * Duo Universal Prompt as a second factor (Duo's OIDC-style "Web SDK v4" protocol, spoken directly):
 *
 *  1. health check, then the browser is sent to https://{apiHost}/oauth/v1/authorize with a request JWT signed
 *     (HS512) with the client secret;
 *  2. Duo sends the browser back to /api/auth/duo/callback with `duo_code` and our `state`;
 *  3. the server exchanges the code at /oauth/v1/token (authenticating with a client-assertion JWT) and checks the
 *     signed id_token: issuer, audience, expiry, the username and an "allow" result;
 *  4. the client that started the prompt, which holds `duoTx`, finishes signing in.
 *
 * Only hashes of `state` and `duoTx` are stored. Each prompt is used once and expires after five minutes. Failing to
 * reach Duo fails closed; OPENPASSWORD_DUO_BYPASS=1 turns Duo off for every account, for an operator locked out by it.
 */

export interface StoredDuo {
  enabled: boolean;
  clientId: string;
  apiHost: string;
  clientSecretSealed?: string;
}

const TX_TTL = 5 * 60_000;

export function duoOf(accountId: string): StoredDuo {
  const row = one<{ duo: string }>("SELECT duo FROM accounts WHERE id = ?", accountId);
  const v = JSON.parse(row?.duo || "{}") as Partial<StoredDuo>;
  return { enabled: !!v.enabled, clientId: v.clientId ?? "", apiHost: v.apiHost ?? "", clientSecretSealed: v.clientSecretSealed };
}

/** Whether this person's sign-ins need Duo. Single sign-on accounts leave that to their identity provider. */
export const duoRequired = (user: UserRow) => user.kind === "person" && user.auth_method !== "sso" && process.env.OPENPASSWORD_DUO_BYPASS !== "1" && duoOf(user.account_id).enabled;

/** A test server on this machine is allowed only when OPENPASSWORD_TEST_DUO_ALLOW_HTTP=1. */
const localTestHost = (host: string) => process.env.OPENPASSWORD_TEST_DUO_ALLOW_HTTP === "1" && /^http:\/\/(localhost|127\.0\.0\.1):\d{1,5}$/.test(host);

/** The API hostname from the Duo Admin Panel; nothing else is ever contacted. */
export function normalizeApiHost(input: string): string {
  const s = input.trim().replace(/\/$/, "");
  if (localTestHost(s)) return s;
  const host = s.replace(/^https:\/\//i, "").toLowerCase();
  if (!/^api-[a-z0-9]{4,32}\.(duosecurity|duofederal)\.com$/.test(host)) throw new HttpError(400, "invalid", msg("Enter the API hostname from the Duo Admin Panel, like api-xxxxxxxx.duosecurity.com"));
  return host;
}

const baseUrl = (apiHost: string) => (localTestHost(apiHost) ? apiHost : `https://${normalizeApiHost(apiHost)}`);
export const duoRedirectUri = (req: Request) => `${appUrl(req)}/api/auth/duo/callback`;

const signed = (claims: Record<string, unknown>, secret: string, audience: string, clientId: string, subject = true) => {
  const jwt = new SignJWT(claims).setProtectedHeader({ alg: "HS512", typ: "JWT" }).setIssuer(clientId).setAudience(audience).setIssuedAt().setExpirationTime("5m").setJti(crypto.randomBytes(18).toString("base64url"));
  if (subject) jwt.setSubject(clientId);
  return jwt.sign(new TextEncoder().encode(secret));
};

const unavailable = () => new HttpError(502, "duo_unavailable", msg("Duo can't be reached or isn't set up correctly. Try again in a moment, or contact your administrator."));

async function post(url: string, form: Record<string, string>): Promise<Record<string, unknown>> {
  const res = await fetch(url, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded", "user-agent": "OpenPassword/1.0 node" },
    body: new URLSearchParams(form).toString(),
    signal: AbortSignal.timeout(8000),
    redirect: "error",
  });
  const body = (await res.json().catch(() => ({}))) as Record<string, unknown>;
  if (!res.ok) throw new Error(`HTTP ${res.status} ${String(body.error ?? body.message ?? "")}`.slice(0, 200));
  return body;
}

/** Asks Duo whether it can take a prompt with these credentials. */
export async function duoHealthCheck(cfg: StoredDuo): Promise<void> {
  try {
    if (!cfg.clientSecretSealed || !cfg.clientId) throw new Error("not configured");
    const url = `${baseUrl(cfg.apiHost)}/oauth/v1/health_check`;
    const r = await post(url, { client_id: cfg.clientId, client_assertion: await signed({}, openSecret(cfg.clientSecretSealed), url, cfg.clientId) });
    if (r.stat !== "OK") throw new Error(`stat ${String(r.stat)} ${String(r.message ?? "")}`.slice(0, 200));
  } catch (e) {
    logger.warn("duo health check failed", { error: String((e as Error).message) });
    throw unavailable();
  }
}

/** Starts a prompt for `user`: the address to open, and the handle that redeems its result. */
export async function startDuo(req: Request, user: UserRow): Promise<{ url: string; duoTx: string }> {
  const cfg = duoOf(user.account_id);
  if (!duoRequired(user)) throw new HttpError(400, "no_duo", msg("Duo isn't turned on for this account."));
  await duoHealthCheck(cfg);
  const state = crypto.randomBytes(32).toString("base64url");
  const duoTx = crypto.randomBytes(32).toString("base64url");
  const now = Date.now();
  run("DELETE FROM duo_transactions WHERE expires_at < ?", now);
  run("INSERT INTO duo_transactions (state_hash, tx_hash, user_id, result, created_at, expires_at) VALUES (?,?,?,'pending',?,?)", sha256hex(state), sha256hex(duoTx), user.id, now, now + TX_TTL);
  const base = baseUrl(cfg.apiHost);
  const request = await signed(
    { response_type: "code", scope: "openid", client_id: cfg.clientId, redirect_uri: duoRedirectUri(req), state, duo_uname: user.email, use_duo_code_attribute: true },
    openSecret(cfg.clientSecretSealed!),
    base,
    cfg.clientId,
    false,
  );
  return { url: `${base}/oauth/v1/authorize?${new URLSearchParams({ response_type: "code", client_id: cfg.clientId, request })}`, duoTx };
}

export type DuoOutcome = "allow" | "deny" | "expired";

/** The browser is back from Duo: exchange the code (once) and record the result on the transaction. */
export async function finishDuoPrompt(req: Request, state: string, code: string): Promise<DuoOutcome> {
  const key = sha256hex(state);
  // claim it first, so a repeated callback can't exchange twice or overwrite a result
  const row = one<{ user_id: string }>("UPDATE duo_transactions SET result = 'exchanging' WHERE state_hash = ? AND result = 'pending' AND expires_at > ? RETURNING user_id", key, Date.now());
  if (!row) return "expired";
  const settle = (result: "allow" | "deny") => {
    run("UPDATE duo_transactions SET result = ? WHERE state_hash = ?", result, key);
    return result;
  };
  const user = userById(row.user_id);
  if (!user || !code) return settle("deny");
  const cfg = duoOf(user.account_id);
  if (!cfg.clientSecretSealed) return settle("deny");
  try {
    const secret = openSecret(cfg.clientSecretSealed);
    const tokenUrl = `${baseUrl(cfg.apiHost)}/oauth/v1/token`;
    const r = await post(tokenUrl, {
      grant_type: "authorization_code",
      code,
      redirect_uri: duoRedirectUri(req),
      client_id: cfg.clientId,
      client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
      client_assertion: await signed({}, secret, tokenUrl, cfg.clientId),
    });
    const { payload } = await jwtVerify(String(r.id_token ?? ""), new TextEncoder().encode(secret), {
      algorithms: ["HS512"],
      issuer: tokenUrl,
      audience: cfg.clientId,
      requiredClaims: ["exp", "iat"],
      clockTolerance: 60,
    });
    const sameUser = String(payload.preferred_username ?? "").toLowerCase() === user.email.toLowerCase();
    const allowed = (payload.auth_result as { result?: string } | undefined)?.result === "allow";
    if (!sameUser) logger.warn("duo answered for another username", { userId: user.id });
    return settle(sameUser && allowed ? "allow" : "deny");
  } catch (e) {
    logger.warn("duo code exchange failed", { error: String((e as Error).message).slice(0, 200), userId: user.id });
    return settle("deny");
  }
}

function transaction(duoTx: string, userId: string) {
  return one<{ state_hash: string; result: string }>("SELECT state_hash, result FROM duo_transactions WHERE tx_hash = ? AND user_id = ? AND expires_at > ?", sha256hex(String(duoTx)), userId, Date.now());
}

export function duoStatus(duoTx: string, userId: string): "pending" | "allow" | "deny" {
  const t = transaction(duoTx, userId);
  return !t || t.result === "deny" ? "deny" : t.result === "allow" ? "allow" : "pending";
}

/** 409 `duo_pending` while the prompt isn't finished. Call before counting an attempt: clients poll. */
export function assertDuoFinished(duoTx: string, userId: string) {
  if (duoStatus(duoTx, userId) === "pending") throw new HttpError(409, "duo_pending", msg("Finish the Duo prompt, then try again."));
}

/** Redeems a finished prompt (single use). False when it was denied, expired, unknown or already used. */
export function consumeDuo(duoTx: string, userId: string): boolean {
  assertDuoFinished(duoTx, userId);
  const r = one<{ result: string }>("DELETE FROM duo_transactions WHERE tx_hash = ? AND user_id = ? AND expires_at > ? RETURNING result", sha256hex(String(duoTx)), userId, Date.now());
  return r?.result === "allow";
}
