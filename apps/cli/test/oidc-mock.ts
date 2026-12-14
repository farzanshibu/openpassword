/** A local OIDC issuer for the workload identity tests: discovery, JWKS and signed tokens. */
import http from "node:http";
import type { AddressInfo } from "node:net";
import { SignJWT, exportJWK, generateKeyPair, type CryptoKey, type JWK, type JWTPayload } from "jose";

export async function startIssuer(alg = "RS256") {
  let kid = 0;
  let pair: { privateKey: CryptoKey; publicKey: CryptoKey };
  let jwk: JWK;
  const state = { down: false, claimedIssuer: null as string | null, jwksFetches: 0 };
  const rotate = async () => {
    pair = await generateKeyPair(alg, { extractable: true });
    jwk = { ...(await exportJWK(pair.publicKey)), kid: `k${++kid}`, alg, use: "sig" };
  };
  await rotate();
  const server = http.createServer((req, res) => {
    const send = (status: number, body: unknown) => {
      res.writeHead(status, { "content-type": "application/json" });
      res.end(JSON.stringify(body));
    };
    if (state.down) return send(500, {});
    if (req.url === "/.well-known/openid-configuration") return send(200, { issuer: state.claimedIssuer ?? url, jwks_uri: `${url}/keys` });
    if (req.url === "/keys") {
      state.jwksFetches++;
      return send(200, { keys: [jwk] });
    }
    send(404, {});
  });
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", () => r()));
  const url = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;

  /** A token like a CI platform's. `claims` override the defaults; an undefined value leaves the claim out. */
  const token = (claims: JWTPayload = {}, o: { key?: CryptoKey; header?: Record<string, unknown> } = {}) => {
    const now = Math.floor(Date.now() / 1000);
    const payload = JSON.parse(JSON.stringify({ iss: url, aud: "https://connect.test", sub: "repo:acme/app:ref:refs/heads/main", iat: now, exp: now + 300, ...claims })) as JWTPayload;
    return new SignJWT(payload).setProtectedHeader({ alg, kid: `k${kid}`, typ: "JWT", ...o.header }).sign(o.key ?? pair.privateKey);
  };

  return {
    url,
    state,
    token,
    rotate,
    jwks: () => ({ keys: [jwk] }),
    close: () => new Promise<void>((r) => (server.closeAllConnections(), server.close(() => r()))),
  };
}
