/**
 * Workload identity for opw connect: a CI job or a service presents the OIDC ID token its platform gives it
 * (GitHub Actions, GitLab CI, a Kubernetes service account…) instead of a stored access token, and trust rules say
 * which tokens are accepted and what they may do. See docs/connect.md.
 *
 * A token is accepted only when a rule's issuer equals its `iss`, the signature verifies against that issuer's keys
 * with an asymmetric algorithm (never "none" or HS*), its audience is one the rule names, it isn't expired or older
 * than the rule allows, and its subject and claims meet every condition of the rule.
 */
import { createLocalJWKSet, createRemoteJWKSet, decodeJwt, errors, jwtVerify, type JWTPayload, type JWTVerifyGetKey } from "jose";
import fs from "node:fs";

export interface TrustRule {
  id: string;
  name: string;
  /** compared with the token's `iss` exactly */
  issuer: string;
  /** the token's `aud` must contain one of these */
  audience: string[];
  /** patterns for `sub` (any of them) */
  subject: string[];
  /** patterns for other claims: every claim named must match one of its patterns */
  claims: Record<string, string[]>;
  /** vault ids; null: every vault the account can open */
  vaults: string[] | null;
  write: boolean;
  /** how long after its `iat` a token is accepted, in ms (whatever its `exp` says) */
  maxTokenAge: number;
  createdAt: number;
  expiresAt: number | null;
  /** where the issuer's signing keys are, when not through OpenID discovery */
  jwksUrl?: string;
  jwksFile?: string;
}

/** Signature algorithms accepted: public-key ones only. */
export const ALGORITHMS = ["RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ES512", "EdDSA"];
export const DEFAULT_MAX_TOKEN_AGE = 3_600_000;
const CLOCK_TOLERANCE_S = 30;
const MAX_TOKEN_BYTES = 16_384;
const DISCOVERY_TTL = 10 * 60_000;
const FETCH_TIMEOUT = 5000;

const GITHUB_ISSUER = "https://token.actions.githubusercontent.com";
const GITLAB_ISSUER = "https://gitlab.com";

const LOOPBACK = new Set(["127.0.0.1", "localhost", "[::1]"]);

/**
 * Why a URL can't be used for an issuer or its keys, or null. https only; OPENPASSWORD_TEST_OIDC_ALLOW_HTTP=1 also
 * allows http on this machine (tests with a mock issuer).
 */
export function urlProblem(value: string): string | null {
  let u: URL;
  try {
    u = new URL(value);
  } catch {
    return `"${value}" isn't a URL.`;
  }
  if (u.username || u.password || u.hash || u.search) return `"${value}" can't have a username, query or fragment.`;
  if (u.protocol === "https:") return null;
  if (u.protocol === "http:" && LOOPBACK.has(u.hostname) && process.env.OPENPASSWORD_TEST_OIDC_ALLOW_HTTP === "1") return null;
  return `"${value}" must be an https URL.`;
}

// ───────────────────────────── conditions ─────────────────────────────

const escape = (s: string) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

/** `*` stands for any characters except ":"; at the very end of the pattern, for anything. */
export function matchPattern(pattern: string, value: string): boolean {
  if (!pattern.includes("*")) return pattern === value;
  const trailing = pattern.endsWith("*");
  const body = trailing ? pattern.replace(/\*+$/, "") : pattern;
  const re = body.split("*").map(escape).join("[^:]*");
  return new RegExp(`^${re}${trailing ? "[\\s\\S]*" : ""}$`).test(value);
}

/**
 * A wildcard is only accepted after something that narrows the match to one owner or namespace: a "/" (repo:acme/*,
 * project_path:group/*) or three ":" (system:serviceaccount:namespace:*). "repo:*" and "*" are refused.
 */
export function patternProblem(pattern: string): string | null {
  if (!pattern.trim()) return "An empty condition matches nothing.";
  if (!pattern.includes("*")) return null;
  const prefix = pattern.slice(0, pattern.indexOf("*")).replace(/^[a-z][a-z0-9+.-]*:\/\//i, "");
  if (/[^/:]\//.test(prefix) || (prefix.match(/:/g)?.length ?? 0) >= 3) return null;
  return `"${pattern}" matches too much: put an owner or namespace before the "*", as in repo:acme/* or system:serviceaccount:prod:*.`;
}

/** Shared issuers sign tokens for everyone who uses them: a rule has to say whose it trusts. */
function ownerProblem(r: Pick<TrustRule, "issuer" | "subject" | "claims">): string | null {
  const all = (name: string, ok: (v: string) => boolean) => !!r.claims[name]?.length && r.claims[name].every(ok);
  const exact = (name: string) => all(name, (v) => !v.includes("*"));
  const subjects = (re: RegExp) => !!r.subject.length && r.subject.every((s) => re.test(s));
  if (r.issuer === GITHUB_ISSUER || r.issuer.startsWith(`${GITHUB_ISSUER}/`)) {
    if (subjects(/^repo:[^/*:]+\//) || exact("repository_owner") || exact("repository_owner_id") || exact("repository_id") || all("repository", (v) => /^[^/*]+\//.test(v))) return null;
    return "Anyone on GitHub can get a token from this issuer: name the owner, e.g. --subject 'repo:acme/app:ref:refs/heads/main' or --claim repository_owner=acme.";
  }
  if (r.issuer === GITLAB_ISSUER) {
    if (subjects(/^project_path:[^/*:]+\//) || exact("namespace_path") || exact("namespace_id") || exact("project_id") || all("project_path", (v) => /^[^/*]+\//.test(v))) return null;
    return "Anyone on GitLab.com can get a token from this issuer: name the project or group, e.g. --subject 'project_path:acme/app:ref_type:branch:ref:main' or --claim namespace_path=acme.";
  }
  return r.subject.length ? null : "Say which workload is trusted with --subject (the token's sub claim).";
}

const strings = (v: unknown): v is string[] => Array.isArray(v) && v.every((x) => typeof x === "string");

/** Why a rule can't be used, or null. Checked when it's added and again each time it's applied. */
export function ruleProblem(r: TrustRule): string | null {
  if (typeof r.issuer !== "string") return "The issuer is missing.";
  const url = urlProblem(r.issuer) ?? (r.jwksUrl ? urlProblem(r.jwksUrl) : null);
  if (url) return url;
  if (!strings(r.audience) || !r.audience.length || r.audience.some((a) => !a.trim() || a.includes("*"))) return "Name the audience the tokens are made for (--audience), without wildcards.";
  if (!strings(r.subject) || !r.claims || typeof r.claims !== "object" || !Object.values(r.claims).every((v) => strings(v) && v.length)) return "The conditions aren't valid.";
  if (["iss", "aud", "exp", "iat", "nbf", "sub"].some((c) => c in r.claims)) return "Use --issuer, --audience and --subject for iss, aud and sub; exp, iat and nbf are always checked.";
  for (const p of [...r.subject, ...Object.values(r.claims).flat()]) {
    const bad = patternProblem(p);
    if (bad) return bad;
  }
  if (r.vaults !== null && !strings(r.vaults)) return "The vaults aren't valid.";
  if (!(r.maxTokenAge > 0)) return "The maximum token age isn't valid.";
  return ownerProblem(r);
}

const claimValues = (v: unknown): string[] => (Array.isArray(v) ? v.flatMap(claimValues) : ["string", "number", "boolean"].includes(typeof v) ? [String(v)] : []);
const meets = (value: unknown, patterns: string[]) => claimValues(value).some((v) => v.length <= 2048 && patterns.some((p) => matchPattern(p, v)));

export function conditionsMet(r: TrustRule, claims: JWTPayload): boolean {
  if (r.subject.length && !(typeof claims.sub === "string" && meets(claims.sub, r.subject))) return false;
  return Object.entries(r.claims).every(([name, patterns]) => Object.hasOwn(claims, name) && meets(claims[name], patterns));
}

// ───────────────────────────── keys ─────────────────────────────

const discovered = new Map<string, { keys: Promise<JWTVerifyGetKey>; until: number }>();
const remote = new Map<string, JWTVerifyGetKey>();

export class WorkloadError extends Error {
  status: number;
  code: string;
  constructor(status: number, code: string, message: string) {
    super(message);
    this.status = status;
    this.code = code;
  }
}

function remoteKeys(url: string): JWTVerifyGetKey {
  let keys = remote.get(url);
  if (!keys) {
    keys = createRemoteJWKSet(new URL(url), { timeoutDuration: FETCH_TIMEOUT, cooldownDuration: 30_000, cacheMaxAge: DISCOVERY_TTL });
    remote.set(url, keys);
  }
  return keys;
}

async function discover(issuer: string): Promise<JWTVerifyGetKey> {
  const res = await fetch(`${issuer.replace(/\/$/, "")}/.well-known/openid-configuration`, { redirect: "error", signal: AbortSignal.timeout(FETCH_TIMEOUT), headers: { accept: "application/json" } });
  if (!res.ok) throw new Error(`discovery answered ${res.status}`);
  const doc = (await res.json()) as { issuer?: unknown; jwks_uri?: unknown };
  if (doc.issuer !== issuer) throw new Error(`the discovery document is for another issuer (${JSON.stringify(doc.issuer)})`);
  if (typeof doc.jwks_uri !== "string" || urlProblem(doc.jwks_uri.split("?")[0])) throw new Error("the discovery document has no https jwks_uri");
  return remoteKeys(doc.jwks_uri);
}

async function keysFor(r: TrustRule): Promise<JWTVerifyGetKey> {
  // read each time, so replacing the file rotates the keys
  if (r.jwksFile) return createLocalJWKSet(JSON.parse(fs.readFileSync(r.jwksFile, "utf8")));
  if (r.jwksUrl) return remoteKeys(r.jwksUrl);
  const hit = discovered.get(r.issuer);
  if (hit && hit.until > Date.now()) return hit.keys;
  const entry = { keys: discover(r.issuer), until: Date.now() + DISCOVERY_TTL };
  discovered.set(r.issuer, entry);
  // a failure is remembered briefly, so bad requests can't hammer the issuer
  entry.keys.catch(() => (entry.until = Date.now() + 10_000));
  return entry.keys;
}

// ───────────────────────────── verification ─────────────────────────────

export const looksLikeJwt = (t: string) => /^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*$/.test(t);

export interface Verified {
  rule: TrustRule;
  claims: JWTPayload;
}

function failure(e: unknown, issuer: string): WorkloadError {
  if (e instanceof errors.JWTExpired) return new WorkloadError(401, "expired", e.claim === "iat" ? "The ID token is older than the trust rule allows." : "The ID token has expired.");
  if (e instanceof errors.JWTClaimValidationFailed) return new WorkloadError(401, "invalid_token", e.claim === "aud" ? "The ID token was made for another audience." : `The ID token's "${e.claim}" claim isn't acceptable.`);
  if (e instanceof errors.JOSEAlgNotAllowed) return new WorkloadError(401, "invalid_token", "The ID token's signature algorithm isn't accepted.");
  if (e instanceof errors.JWSSignatureVerificationFailed || e instanceof errors.JWKSNoMatchingKey) return new WorkloadError(401, "invalid_token", "The ID token's signature doesn't verify with the issuer's keys.");
  if (e instanceof errors.JWSInvalid || e instanceof errors.JWTInvalid || e instanceof errors.JOSENotSupported) return new WorkloadError(401, "invalid_token", "That isn't a valid ID token.");
  // fetching or reading the keys failed
  return new WorkloadError(503, "issuer_unavailable", `Can't get the signing keys of ${issuer}: ${e instanceof Error ? e.message : String(e)}`);
}

/** The first rule that accepts the token. Throws a WorkloadError that says why none does. */
export async function verifyWorkload(token: string, rules: TrustRule[], now = Date.now()): Promise<Verified> {
  if (token.length > MAX_TOKEN_BYTES) throw new WorkloadError(401, "invalid_token", "That ID token is too long.");
  let iss: unknown;
  try {
    iss = decodeJwt(token).iss;
  } catch {
    throw new WorkloadError(401, "invalid_token", "That isn't a valid ID token.");
  }
  const candidates = rules.filter((r) => r.issuer === iss && !(r.expiresAt && r.expiresAt <= now) && !ruleProblem(r));
  if (!candidates.length) throw new WorkloadError(401, "unauthorized", "No trust rule accepts this ID token.");
  let why: WorkloadError | null = null;
  for (const rule of candidates) {
    try {
      const { payload } = await jwtVerify(token, await keysFor(rule), {
        issuer: rule.issuer,
        audience: rule.audience,
        algorithms: ALGORITHMS,
        requiredClaims: ["exp", "iat", "sub"],
        maxTokenAge: Math.ceil(rule.maxTokenAge / 1000),
        clockTolerance: CLOCK_TOLERANCE_S,
        currentDate: new Date(now),
      });
      if (conditionsMet(rule, payload)) return { rule, claims: payload };
      why = new WorkloadError(401, "unauthorized", "No trust rule accepts this ID token: its subject or claims don't match.");
    } catch (e) {
      why ??= failure(e, rule.issuer);
    }
  }
  throw why!;
}
