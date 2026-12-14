/** Workload identity: which OIDC ID tokens a trust rule accepts (src/workload.ts). */
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { after, before, describe, it } from "node:test";
import { SignJWT, generateKeyPair } from "jose";
import { WorkloadError, matchPattern, patternProblem, ruleProblem, urlProblem, verifyWorkload, type TrustRule } from "../src/workload.ts";
import { startIssuer } from "./oidc-mock.ts";

process.env.OPENPASSWORD_TEST_OIDC_ALLOW_HTTP = "1";

let issuer: Awaited<ReturnType<typeof startIssuer>>;
before(async () => (issuer = await startIssuer()));
after(() => issuer.close());

const rule = (o: Partial<TrustRule> = {}): TrustRule => ({
  id: "r1",
  name: "deploy",
  issuer: issuer.url,
  audience: ["https://connect.test"],
  subject: ["repo:acme/app:ref:refs/heads/main"],
  claims: {},
  vaults: null,
  write: false,
  maxTokenAge: 3_600_000,
  createdAt: Date.now(),
  expiresAt: null,
  ...o,
});

const refused = async (token: string, rules: TrustRule[], match: RegExp, code?: string) =>
  assert.rejects(verifyWorkload(token, rules), (e: unknown) => {
    assert.ok(e instanceof WorkloadError, String(e));
    assert.match(e.message, match);
    if (code) assert.equal(e.code, code);
    return true;
  });

describe("trust rules", () => {
  it("wildcards need an owner or namespace in front", () => {
    for (const bad of ["*", "*/app", "repo:*", "repo:*:ref:refs/heads/main", "project_path:*", "system:serviceaccount:*", "system:serviceaccount:*:ci", "https://*", ""]) {
      assert.ok(patternProblem(bad), `"${bad}" must be refused`);
    }
    for (const fine of ["repo:acme/*", "repo:acme/app:ref:refs/heads/release/*", "system:serviceaccount:prod:*", "project_path:group/*:ref_type:branch:ref:main", "exact"]) {
      assert.equal(patternProblem(fine), null, fine);
    }
  });

  it("* inside a pattern never crosses a ':'", () => {
    assert.ok(matchPattern("repo:acme/*:ref:refs/heads/main", "repo:acme/app:ref:refs/heads/main"));
    assert.ok(!matchPattern("repo:acme/*:ref:refs/heads/main", "repo:acme/app:environment:x:ref:refs/heads/main"));
    assert.ok(matchPattern("repo:acme/*", "repo:acme/app:pull_request"));
    assert.ok(!matchPattern("repo:acme/*", "repo:acme-evil/app:pull_request"));
    assert.ok(!matchPattern("repo:acme/app", "repo:acme/app2"));
    assert.ok(!matchPattern("a.c", "abc"));
  });

  it("shared issuers need the owner pinned", () => {
    const github = "https://token.actions.githubusercontent.com";
    const gitlab = "https://gitlab.com";
    assert.ok(ruleProblem(rule({ issuer: github, subject: [] })));
    assert.ok(ruleProblem(rule({ issuer: github, subject: [], claims: { ref: ["refs/heads/main"] } })), "any repository's main branch");
    assert.equal(ruleProblem(rule({ issuer: github })), null);
    assert.equal(ruleProblem(rule({ issuer: github, subject: [], claims: { repository_owner: ["acme"] } })), null);
    assert.ok(ruleProblem(rule({ issuer: github, subject: ["repo:acme/app:environment:prod", "repository_owner:x"] })), "every alternative is pinned");
    assert.ok(ruleProblem(rule({ issuer: gitlab, subject: [], claims: { ref_protected: ["true"] } })));
    assert.equal(ruleProblem(rule({ issuer: gitlab, subject: ["project_path:acme/app:ref_type:branch:ref:main"] })), null);
    assert.ok(ruleProblem(rule({ subject: [] })), "other issuers need a subject");
  });

  it("need an audience, https, and no iss/aud/sub as claims", () => {
    assert.ok(ruleProblem(rule({ audience: [] })));
    assert.ok(ruleProblem(rule({ audience: ["*"] })));
    assert.ok(ruleProblem(rule({ claims: { sub: ["x"] } })));
    assert.ok(urlProblem("http://issuer.example.com"), "http elsewhere stays refused even in tests");
    assert.ok(urlProblem("https://user:pw@issuer.example.com"));
    assert.equal(urlProblem("https://issuer.example.com/path"), null);
    delete process.env.OPENPASSWORD_TEST_OIDC_ALLOW_HTTP;
    try {
      assert.ok(urlProblem("http://127.0.0.1:1234"));
      assert.ok(ruleProblem(rule()), "a stored http rule stops working without the override");
    } finally {
      process.env.OPENPASSWORD_TEST_OIDC_ALLOW_HTTP = "1";
    }
  });
});

describe("ID tokens", () => {
  it("accepts a token that meets a rule, through discovery", async () => {
    const r = await verifyWorkload(await issuer.token(), [rule()]);
    assert.equal(r.rule.name, "deploy");
    assert.equal(r.claims.sub, "repo:acme/app:ref:refs/heads/main");
  });

  it("checks issuer, audience, expiry, age, subject and claims", async () => {
    const now = Math.floor(Date.now() / 1000);
    await refused(await issuer.token({ iss: `${issuer.url}/` }), [rule()], /No trust rule/);
    await refused(await issuer.token({ aud: "https://other" }), [rule()], /another audience/);
    await refused(await issuer.token({ aud: undefined }), [rule()], /another audience|"aud"/);
    await refused(await issuer.token({ exp: now - 120 }), [rule()], /expired/, "expired");
    await refused(await issuer.token({ exp: undefined }), [rule()], /"exp"/);
    await refused(await issuer.token({ iat: undefined }), [rule()], /"iat"/);
    await refused(await issuer.token({ sub: undefined }), [rule()], /"sub"/);
    await refused(await issuer.token({ iat: now - 7200 }), [rule()], /older than/, "expired");
    await refused(await issuer.token({ nbf: now + 3600 }), [rule()], /"nbf"/);
    await refused(await issuer.token({ sub: "repo:acme/app:pull_request" }), [rule()], /subject or claims/);
    const claims = rule({ claims: { environment: ["production", "staging"], groups: ["deployers"] } });
    await verifyWorkload(await issuer.token({ environment: "staging", groups: ["a", "deployers"] }), [claims]);
    await refused(await issuer.token({ environment: "dev", groups: ["deployers"] }), [claims], /subject or claims/);
    await refused(await issuer.token({ environment: "production" }), [claims], /subject or claims/);
    await refused(await issuer.token(), [rule({ expiresAt: Date.now() - 1 })], /No trust rule/);
  });

  it("takes the first rule that accepts it", async () => {
    const r = await verifyWorkload(await issuer.token(), [rule({ name: "other", subject: ["repo:other/x:pull_request"] }), rule({ name: "second" }), rule({ name: "third", write: true })]);
    assert.deepEqual([r.rule.name, r.rule.write], ["second", false]);
  });

  it("refuses alg none, HMAC with the public key, and another key", async () => {
    const good = await issuer.token();
    const [, payload] = good.split(".");
    const none = `${Buffer.from('{"alg":"none"}').toString("base64url")}.${payload}.`;
    await refused(none, [rule()], /algorithm|valid ID token/);
    const secret = new TextEncoder().encode(JSON.stringify(issuer.jwks().keys[0]));
    const hmac = await new SignJWT(JSON.parse(Buffer.from(payload, "base64url").toString())).setProtectedHeader({ alg: "HS256", kid: "k1" }).sign(secret);
    await refused(hmac, [rule()], /algorithm/);
    const other = await generateKeyPair("RS256");
    await refused(await issuer.token({}, { key: other.privateKey }), [rule()], /signature/);
    // a key in the token's own header is not used
    await refused(await issuer.token({}, { key: other.privateKey, header: { jku: "http://127.0.0.1:1/keys", kid: "unknown" } }), [rule()], /signature/);
    await refused(good.slice(0, -4) + "AAAA", [rule()], /signature/);
    await refused("a.b.c", [rule()], /valid ID token/);
    await refused("x".repeat(20_000), [rule()], /too long/);
  });

  it("reads keys from a file, and says when the issuer can't be reached", async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "opw-oidc-"));
    const file = path.join(dir, "jwks.json");
    fs.writeFileSync(file, JSON.stringify(issuer.jwks()));
    // an https issuer Connect can't reach, as inside a cluster
    const inside = rule({ issuer: "https://kubernetes.invalid", jwksFile: file, subject: ["system:serviceaccount:prod:*"] });
    const token = await issuer.token({ iss: "https://kubernetes.invalid", sub: "system:serviceaccount:prod:api" });
    await verifyWorkload(token, [inside]);
    await refused(await issuer.token({ iss: "https://kubernetes.invalid", sub: "system:serviceaccount:dev:api" }), [inside], /subject or claims/);
    await refused(token, [{ ...inside, jwksFile: path.join(dir, "gone.json") }], /signing keys/, "issuer_unavailable");
    fs.rmSync(dir, { recursive: true, force: true });
  });

  it("refuses a discovery document of another issuer", async () => {
    const other = await startIssuer("ES256");
    other.state.claimedIssuer = "https://someone-else.example";
    await refused(await other.token(), [rule({ issuer: other.url })], /another issuer/, "issuer_unavailable");
    await other.close();
  });
});
