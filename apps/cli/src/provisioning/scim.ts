/** The few SCIM 2.0 requests the sync makes to OpenPassword's own endpoint (docs/scim.md). */
import { CliError, EXIT } from "../errors.ts";
import { HttpFailure, requestJson } from "./http.ts";

export interface ScimUser {
  id: string;
  email: string;
  name: string;
  externalId: string;
  active: boolean;
  guest: boolean;
}

export interface ScimGroup {
  id: string;
  name: string;
  externalId: string;
  members: string[];
}

export interface ScimState {
  users: ScimUser[];
  groups: ScimGroup[];
}

const PAGE = 200;
const PATCH = "urn:ietf:params:scim:api:messages:2.0:PatchOp";
const USER = "urn:ietf:params:scim:schemas:core:2.0:User";
const GROUP = "urn:ietf:params:scim:schemas:core:2.0:Group";
/** members changed in one request (the server takes 1 MB) */
const MEMBERS = 500;

type Json = Record<string, unknown>;
const text = (v: unknown) => (typeof v === "string" ? v : "");
const values = (v: unknown) => (Array.isArray(v) ? v.map((m) => text((m as Json).value)).filter(Boolean) : []);

const toUser = (u: Json): ScimUser => ({ id: text(u.id), email: text(u.userName).toLowerCase(), name: text((u.name as Json | undefined)?.formatted) || text(u.displayName), externalId: text(u.externalId), active: u.active === true, guest: text(u.userType).toLowerCase() === "guest" });
const toGroup = (g: Json): ScimGroup => ({ id: text(g.id), name: text(g.displayName), externalId: text(g.externalId), members: values(g.members) });

export class ScimClient {
  private readonly base: string;
  private readonly token: string;

  constructor(server: string, token: string) {
    this.base = `${server}/scim/v2`;
    this.token = token;
  }

  private async request(method: string, path: string, body?: Json): Promise<Json> {
    const r = await requestJson("the OpenPassword server", this.base + path, {
      method,
      headers: { authorization: `Bearer ${this.token}`, ...(body ? { "content-type": "application/scim+json" } : {}) },
      ...(body ? { body: JSON.stringify(body) } : {}),
      // creating twice would report the first one as a conflict
      repeatable: method !== "POST",
    });
    if (r.status === 401) throw new CliError(`OpenPassword refused the SCIM token${text((r.body as Json | null)?.detail) ? `: ${text((r.body as Json).detail)}` : ""}.`, { exit: EXIT.AUTH, code: "scim_auth", hint: "Create one in the admin console: Integrations → SCIM provisioning." });
    if (r.status >= 400) throw new HttpFailure(text((r.body as Json | null)?.detail) || `The OpenPassword server answered ${r.status}.`, r.status, r.body);
    if (!r.body || typeof r.body !== "object") throw new HttpFailure("That address doesn't answer like an OpenPassword server.", r.status, null, "Check --server.");
    return r.body as Json;
  }

  private async all(kind: string): Promise<Json[]> {
    const out = new Map<string, Json>();
    for (let start = 1; ; start += PAGE) {
      const r = await this.request("GET", `/${kind}?startIndex=${start}&count=${PAGE}`);
      if (!Array.isArray(r.Resources) || typeof r.totalResults !== "number") throw new CliError("That address doesn't answer like an OpenPassword server.", { hint: "Check --server." });
      for (const x of r.Resources as Json[]) out.set(text(x.id), x);
      if (start + PAGE > r.totalResults) return [...out.values()];
    }
  }

  read = async (): Promise<ScimState> => ({ users: (await this.all("Users")).map(toUser), groups: (await this.all("Groups")).map(toGroup) });

  createUser = async (u: { email: string; name: string; externalId: string }) =>
    toUser(await this.request("POST", "/Users", { schemas: [USER], userName: u.email, ...(u.name ? { displayName: u.name } : {}), externalId: u.externalId, active: true }));

  updateUser = async (id: string, change: { active?: boolean; externalId?: string; displayName?: string }) => toUser(await this.request("PATCH", `/Users/${id}`, { schemas: [PATCH], Operations: [{ op: "replace", value: change }] }));

  createGroup = async (name: string, externalId: string) => toGroup(await this.request("POST", "/Groups", { schemas: [GROUP], displayName: name, externalId }));

  updateGroup = async (id: string, change: { displayName?: string; externalId?: string }) => void (await this.request("PATCH", `/Groups/${id}?excludedAttributes=members`, { schemas: [PATCH], Operations: [{ op: "replace", value: change }] }));

  async changeMembers(id: string, op: "add" | "remove", ids: string[]) {
    for (let i = 0; i < ids.length; i += MEMBERS) {
      await this.request("PATCH", `/Groups/${id}?excludedAttributes=members`, { schemas: [PATCH], Operations: [{ op, path: "members", value: ids.slice(i, i + MEMBERS).map((value) => ({ value })) }] });
    }
  }
}
