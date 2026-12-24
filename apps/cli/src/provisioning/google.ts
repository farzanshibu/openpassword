/**
 * Reads people and groups from Google Workspace's Directory API, as a service account that acts for an administrator
 * (domain-wide delegation) with read-only scopes. Nothing is ever changed at Google.
 *
 * https://developers.google.com/identity/protocols/oauth2/service-account#httprest
 * https://developers.google.com/workspace/admin/directory/reference/rest/v1
 */
import { createPrivateKey, sign, type KeyObject } from "node:crypto";
import { CliError, EXIT, usageError } from "../errors.ts";
import { HttpFailure, requestJson } from "./http.ts";

export const SCOPES = ["user", "group", "group.member"].map((s) => `https://www.googleapis.com/auth/admin.directory.${s}.readonly`);
const TOKEN_URL = "https://oauth2.googleapis.com/token";
const API_URL = "https://admin.googleapis.com/admin/directory/v1";

export interface GoogleKey {
  email: string;
  keyId?: string;
  key: KeyObject;
}

export interface GoogleUser {
  id: string;
  email: string;
  name: string;
  /** false: suspended or archived in Google */
  active: boolean;
}

export interface GoogleGroup {
  id: string;
  email: string;
  name: string;
  aliases: string[];
}

export interface Directory {
  users: Map<string, GoogleUser>;
  /** every group that exists, whether it is synced or not */
  groupIds: Set<string>;
  /** the groups to sync, with the ids of their members (nested groups included) */
  groups: (GoogleGroup & { members: Set<string> })[];
  /** members from outside the Google Workspace account */
  external: number;
}

/** A service account's JSON key file. Errors never quote it. */
export function parseGoogleKey(text: string): GoogleKey {
  const hint = "Create one in the Google Cloud console: IAM & Admin → Service accounts → Keys → Add key (JSON).";
  let j: Record<string, unknown>;
  try {
    j = JSON.parse(text);
  } catch {
    throw usageError("The Google key isn't a JSON key file.", hint);
  }
  if (!j || j.type !== "service_account" || typeof j.client_email !== "string" || typeof j.private_key !== "string") throw usageError("The Google key isn't a service account key.", hint);
  let key: KeyObject;
  try {
    key = createPrivateKey(j.private_key);
  } catch {
    throw usageError("The private key in the Google key file can't be read.", hint);
  }
  if (key.asymmetricKeyType !== "rsa") throw usageError("The private key in the Google key file isn't an RSA key.", hint);
  return { email: j.client_email, key, ...(typeof j.private_key_id === "string" ? { keyId: j.private_key_id } : {}) };
}

const b64 = (v: unknown) => Buffer.from(JSON.stringify(v)).toString("base64url");

/** The signed request for an access token (RFC 7523). */
export function signedAssertion(k: GoogleKey, admin: string, nowSeconds = Math.floor(Date.now() / 1000)): string {
  const head = b64({ alg: "RS256", typ: "JWT", ...(k.keyId ? { kid: k.keyId } : {}) });
  const claims = b64({ iss: k.email, sub: admin, scope: SCOPES.join(" "), aud: TOKEN_URL, iat: nowSeconds, exp: nowSeconds + 3600 });
  return `${head}.${claims}.${sign("sha256", Buffer.from(`${head}.${claims}`), k.key).toString("base64url")}`;
}

/** Tests point this at a stand-in on this computer. Anything else is refused: requests carry a signed credential. */
function endpoints(): { token: string; api: string } {
  const test = process.env.OPENPASSWORD_TEST_GOOGLE_URL;
  if (!test) return { token: TOKEN_URL, api: API_URL };
  let u: URL | null = null;
  try {
    u = new URL(test);
  } catch {
    /* refused below */
  }
  if (!u || u.protocol !== "http:" || !["127.0.0.1", "[::1]"].includes(u.hostname) || u.username || u.password) throw usageError("OPENPASSWORD_TEST_GOOGLE_URL can only be a loopback address.");
  return { token: `${u.origin}/token`, api: `${u.origin}/admin/directory/v1` };
}

type Json = Record<string, unknown>;
const text = (v: unknown) => (typeof v === "string" ? v : "");
const list = (v: unknown) => (Array.isArray(v) ? (v as Json[]) : []);

export class GoogleDirectory {
  private access: { token: string; expiresAt: number } | null = null;
  private readonly key: GoogleKey;
  private readonly admin: string;
  private readonly url = endpoints();

  constructor(key: GoogleKey, admin: string) {
    this.key = key;
    this.admin = admin;
  }

  private async token(): Promise<string> {
    if (this.access && this.access.expiresAt > Date.now() + 60_000) return this.access.token;
    const body = new URLSearchParams({ grant_type: "urn:ietf:params:oauth:grant-type:jwt-bearer", assertion: signedAssertion(this.key, this.admin) }).toString();
    const r = await requestJson("Google", this.url.token, { method: "POST", headers: { "content-type": "application/x-www-form-urlencoded" }, body, repeatable: true });
    const b = (r.body ?? {}) as Json;
    if (r.status !== 200 || !text(b.access_token)) {
      const code = text(b.error);
      const hint =
        code === "unauthorized_client"
          ? `Allow the service account in the Google Admin console: Security → Access and data control → API controls → Domain-wide delegation, with its client ID and these scopes: ${SCOPES.join(",")}`
          : code === "invalid_grant"
            ? "Check that --admin is an administrator of the Google Workspace account, that the key wasn't deleted, and this computer's clock."
            : undefined;
      throw new CliError(`Google refused the sign-in${code ? ` (${code}${text(b.error_description) ? `: ${text(b.error_description)}` : ""})` : ` (${r.status})`}.`, { exit: EXIT.AUTH, code: "google_auth", hint });
    }
    this.access = { token: text(b.access_token), expiresAt: Date.now() + (Number(b.expires_in) || 3600) * 1000 };
    return this.access.token;
  }

  /** Every entry of a list, all pages. */
  private async all(path: string, key: string, params: Record<string, string>): Promise<Json[]> {
    const out: Json[] = [];
    const seen = new Set<string>();
    for (let pageToken = ""; ; ) {
      const q = new URLSearchParams({ ...params, ...(pageToken ? { pageToken } : {}) });
      const r = await requestJson("Google", `${this.url.api}${path}?${q}`, {
        headers: { authorization: `Bearer ${await this.token()}`, accept: "application/json" },
        repeatable: true,
        // Google also answers 403 when asked too often
        slowDown: (status, body) => status === 403 && list((body as { error?: Json } | null)?.error?.errors).some((e) => /rateLimitExceeded/i.test(text(e.reason))),
      });
      if (r.status !== 200 || !r.body || typeof r.body !== "object") {
        const e = (r.body as { error?: Json } | null)?.error;
        throw new HttpFailure(`Google answered ${r.status} for ${key}${text(e?.message) ? `: ${text(e?.message)}` : ""}.`, r.status || 502, null, r.status === 403 ? "Turn on the Admin SDK API in the service account's project, and check that --admin may read users and groups." : undefined);
      }
      out.push(...list((r.body as Json)[key]));
      pageToken = text((r.body as Json).nextPageToken);
      if (!pageToken) return out;
      // never loop on a page that keeps coming back
      if (seen.has(pageToken)) throw new CliError(`Google keeps answering with the same page of ${key}.`);
      seen.add(pageToken);
    }
  }

  /** People and groups. `pick` chooses the groups to sync. Any error leaves nothing half-read: it throws. */
  async read(pick: (groups: GoogleGroup[]) => GoogleGroup[]): Promise<Directory> {
    const users = new Map<string, GoogleUser>();
    for (const u of await this.all("/users", "users", { customer: "my_customer", maxResults: "500", projection: "basic", fields: "nextPageToken,users(id,primaryEmail,name/fullName,suspended,archived)" })) {
      if (!text(u.id) || !text(u.primaryEmail)) throw new CliError("Google sent a user without an id or email address.");
      users.set(text(u.id), { id: text(u.id), email: text(u.primaryEmail).trim().toLowerCase(), name: text((u.name as Json | undefined)?.fullName).trim(), active: u.suspended !== true && u.archived !== true });
    }
    // the administrator we act for is a user: an empty list means something is wrong, not that everyone left
    if (!users.size) throw new CliError("Google returned no users. Nothing was changed.");
    const every = (await this.all("/groups", "groups", { customer: "my_customer", maxResults: "200", fields: "nextPageToken,groups(id,email,name,aliases)" })).map((g) => {
      if (!text(g.id)) throw new CliError("Google sent a group without an id.");
      return { id: text(g.id), email: text(g.email).toLowerCase(), name: text(g.name).trim() || text(g.email), aliases: Array.isArray(g.aliases) ? g.aliases.map((a) => text(a).toLowerCase()) : [] };
    });
    const groups: Directory["groups"] = [];
    let external = 0;
    for (const g of pick(every)) {
      const members = new Set<string>();
      for (const m of await this.all(`/groups/${encodeURIComponent(g.id)}/members`, "members", { maxResults: "200", includeDerivedMembership: "true", fields: "nextPageToken,members(id,type)" })) {
        // "everyone in the organization" as a member
        if (m.type === "CUSTOMER") for (const id of users.keys()) members.add(id);
        else if (users.has(text(m.id))) members.add(text(m.id));
        else if (m.type !== "GROUP") external++;
      }
      groups.push({ ...g, members });
    }
    return { users, groupIds: new Set(every.map((g) => g.id)), groups, external };
  }
}
