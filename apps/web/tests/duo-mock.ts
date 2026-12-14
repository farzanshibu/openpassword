/**
 * A stand-in for Duo's Universal Prompt API (/oauth/v1/health_check, /authorize, /token) for tests: it checks every
 * JWT the way Duo does (HS512 with the client secret, issuer, audience, expiry) and "shows the prompt" by
 * redirecting straight back with a code. `mode` changes what the person or Duo does next.
 *
 *   node --experimental-strip-types --no-warnings tests/duo-mock.ts 3629
 */
import crypto from "node:crypto";
import http from "node:http";
import { pathToFileURL } from "node:url";
import { SignJWT, jwtVerify } from "jose";

export const DUO_CLIENT_ID = "DITESTCLIENTID000001";
export const DUO_CLIENT_SECRET = "duoTestClientSecret000000000000000000001"; // 40 characters

export type DuoMode = "allow" | "deny" | "other-user" | "bad-signature" | "down";

export async function startDuoMock(port = 0) {
  const state = { mode: "allow" as DuoMode, exchanges: 0, problems: [] as string[] };
  const codes = new Map<string, { user: string; redirect: string }>();
  const key = new TextEncoder().encode(DUO_CLIENT_SECRET);
  let base = "";

  const assertion = async (jwt: string, audience: string) => {
    const { payload, protectedHeader } = await jwtVerify(jwt, key, { algorithms: ["HS512"], issuer: DUO_CLIENT_ID, audience, requiredClaims: ["exp", "iat", "jti", "sub"] });
    if (payload.sub !== DUO_CLIENT_ID || protectedHeader.alg !== "HS512") throw new Error("bad assertion");
  };

  const server = http.createServer(async (req, res) => {
    const u = new URL(req.url!, base);
    const json = (status: number, v: unknown) => {
      res.writeHead(status, { "content-type": "application/json" });
      res.end(JSON.stringify(v));
    };
    let raw = "";
    for await (const chunk of req) raw += chunk;
    const form = new URLSearchParams(raw);
    try {
      if (u.pathname === "/oauth/v1/health_check" && req.method === "POST") {
        if (state.mode === "down") return json(503, { stat: "FAIL", message: "down" });
        if (form.get("client_id") !== DUO_CLIENT_ID) return json(400, { stat: "FAIL", message: "invalid_client" });
        await assertion(form.get("client_assertion")!, `${base}/oauth/v1/health_check`);
        return json(200, { stat: "OK", response: { timestamp: Math.floor(Date.now() / 1000) } });
      }
      if (u.pathname === "/oauth/v1/authorize" && req.method === "GET") {
        if (u.searchParams.get("client_id") !== DUO_CLIENT_ID || u.searchParams.get("response_type") !== "code") return json(400, { error: "invalid_request" });
        const { payload } = await jwtVerify(u.searchParams.get("request")!, key, { algorithms: ["HS512"], issuer: DUO_CLIENT_ID, audience: base, requiredClaims: ["exp"] });
        const s = String(payload.state ?? "");
        if (payload.response_type !== "code" || payload.scope !== "openid" || payload.client_id !== DUO_CLIENT_ID || s.length < 16 || !payload.duo_uname || payload.use_duo_code_attribute !== true) {
          throw new Error("bad request JWT");
        }
        const code = crypto.randomBytes(18).toString("base64url");
        codes.set(code, { user: String(payload.duo_uname), redirect: String(payload.redirect_uri) });
        res.writeHead(302, { location: `${payload.redirect_uri}?${new URLSearchParams({ duo_code: code, state: s })}` });
        return res.end();
      }
      if (u.pathname === "/oauth/v1/token" && req.method === "POST") {
        const c = codes.get(form.get("code") ?? "");
        codes.delete(form.get("code") ?? "");
        if (
          !c ||
          form.get("grant_type") !== "authorization_code" ||
          form.get("redirect_uri") !== c.redirect ||
          form.get("client_assertion_type") !== "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
        ) {
          return json(400, { error: "invalid_grant" });
        }
        await assertion(form.get("client_assertion")!, `${base}/oauth/v1/token`);
        state.exchanges++;
        const user = state.mode === "other-user" ? "someone-else@example.com" : c.user;
        const result = state.mode === "deny" ? "deny" : "allow";
        const idToken = await new SignJWT({ preferred_username: user, auth_result: { result, status: result, status_msg: result }, auth_time: Math.floor(Date.now() / 1000) })
          .setProtectedHeader({ alg: "HS512" })
          .setIssuer(`${base}/oauth/v1/token`)
          .setAudience(DUO_CLIENT_ID)
          .setSubject(user)
          .setIssuedAt()
          .setExpirationTime("5m")
          .sign(state.mode === "bad-signature" ? crypto.randomBytes(40) : key);
        return json(200, { id_token: idToken, access_token: crypto.randomBytes(12).toString("base64url"), token_type: "Bearer", expires_in: 300 });
      }
      return json(404, { error: "not_found" });
    } catch (e) {
      state.problems.push(`${u.pathname}: ${(e as Error).message}`);
      return json(400, { stat: "FAIL", error: "invalid_request" });
    }
  });
  await new Promise<void>((r) => server.listen(port, "127.0.0.1", r));
  base = `http://127.0.0.1:${(server.address() as { port: number }).port}`;
  return { url: base, state, close: () => new Promise<void>((r) => (server.closeAllConnections(), server.close(() => r()))) };
}

/**
 * What the person's browser does with the address from duoStart: the prompt, then the redirect back to OpenPassword.
 * Returns the outcome shown on the final page and the callback address (to try replaying it).
 */
export async function completeDuoPrompt(url: string): Promise<{ result: string; callback: string }> {
  const prompt = await fetch(url, { redirect: "manual" });
  const callback = prompt.headers.get("location");
  if (prompt.status !== 302 || !callback) throw new Error(`Duo mock refused the prompt (${prompt.status})`);
  const done = await fetch(callback, { redirect: "manual" });
  const location = done.headers.get("location") ?? "";
  return { result: new URL(location, callback).searchParams.get("result") ?? "", callback };
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const m = await startDuoMock(Number(process.argv[2] ?? 3629));
  console.log(`Duo mock: API host ${m.url}\nclient id ${DUO_CLIENT_ID}\nclient secret ${DUO_CLIENT_SECRET}`);
}
