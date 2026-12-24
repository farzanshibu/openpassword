/** A stand-in for Google's token endpoint and Directory API, for the provisioning tests. */
import assert from "node:assert/strict";
import { generateKeyPairSync, verify, type KeyObject } from "node:crypto";
import http from "node:http";
import type { AddressInfo } from "node:net";

export interface MockUser {
  id: string;
  primaryEmail: string;
  name: { fullName: string };
  suspended?: boolean;
  archived?: boolean;
}
export interface MockGroup {
  id: string;
  email: string;
  name: string;
  aliases?: string[];
  members: { id?: string; type: "USER" | "GROUP" | "CUSTOMER" | "EXTERNAL" }[];
}

export class GoogleMock {
  users: MockUser[] = [];
  groups: MockGroup[] = [];
  admin = "admin@corp.example";
  /** answers to give instead, in order, to requests whose path matches */
  faults: { path: RegExp; status: number; body?: unknown }[] = [];
  requests: string[] = [];
  pageSize = 2;
  url = "";
  keyFile: string;
  private readonly publicKey: KeyObject;
  private readonly server: http.Server;
  private readonly accessToken = `ya29.${Math.random().toString(36).slice(2)}`;

  constructor() {
    const { publicKey, privateKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
    this.publicKey = publicKey;
    this.keyFile = JSON.stringify({ type: "service_account", project_id: "p", private_key_id: "kid1", private_key: privateKey.export({ type: "pkcs8", format: "pem" }), client_email: "sync@p.iam.gserviceaccount.com", client_id: "1", token_uri: "https://evil.example/token" });
    this.server = http.createServer((req, res) => {
      let body = "";
      req.on("data", (d) => (body += d));
      req.on("end", () => {
        const url = new URL(req.url!, "http://x");
        this.requests.push(`${req.method} ${url.pathname}`);
        const send = (status: number, value: unknown) => {
          res.writeHead(status, { "content-type": "application/json" });
          res.end(JSON.stringify(value));
        };
        const i = this.faults.findIndex((f) => f.path.test(url.pathname));
        if (i !== -1) {
          const [f] = this.faults.splice(i, 1);
          return send(f.status, f.body ?? { error: { code: f.status, message: "mock error" } });
        }
        try {
          if (url.pathname === "/token") return this.token(body, send);
          assert.equal(req.headers.authorization, `Bearer ${this.accessToken}`);
          return this.directory(url, send);
        } catch (e) {
          send(400, { error: { code: 400, message: (e as Error).message } });
        }
      });
    });
  }

  async start() {
    await new Promise<void>((r) => this.server.listen(0, "127.0.0.1", r));
    this.url = `http://127.0.0.1:${(this.server.address() as AddressInfo).port}`;
    return this;
  }
  stop() {
    this.server.close();
    this.server.closeAllConnections();
  }

  private token(body: string, send: (s: number, v: unknown) => void) {
    const q = new URLSearchParams(body);
    assert.equal(q.get("grant_type"), "urn:ietf:params:oauth:grant-type:jwt-bearer");
    const [h, c, s] = q.get("assertion")!.split(".");
    assert.ok(verify("sha256", Buffer.from(`${h}.${c}`), this.publicKey, Buffer.from(s, "base64url")), "signature");
    assert.deepEqual(JSON.parse(Buffer.from(h, "base64url").toString()), { alg: "RS256", typ: "JWT", kid: "kid1" });
    const claims = JSON.parse(Buffer.from(c, "base64url").toString());
    assert.equal(claims.aud, "https://oauth2.googleapis.com/token");
    assert.equal(claims.iss, "sync@p.iam.gserviceaccount.com");
    assert.ok(claims.exp - claims.iat <= 3600);
    assert.ok(claims.scope.split(" ").every((x: string) => x.endsWith(".readonly")));
    if (claims.sub !== this.admin) return send(400, { error: "invalid_grant", error_description: "Invalid email or User ID" });
    send(200, { access_token: this.accessToken, expires_in: 3599, token_type: "Bearer" });
  }

  private directory(url: URL, send: (s: number, v: unknown) => void) {
    const p = url.pathname.replace("/admin/directory/v1", "");
    const page = (key: string, rows: unknown[]) => {
      const start = Number(url.searchParams.get("pageToken") ?? 0);
      const next = start + this.pageSize;
      // like Google, an empty list has no key at all
      send(200, { ...(rows.length ? { [key]: rows.slice(start, next) } : {}), ...(next < rows.length ? { nextPageToken: String(next) } : {}) });
    };
    if (p !== "/users" && p !== "/groups") {
      const g = this.groups.find((x) => p === `/groups/${x.id}/members`);
      if (!g) return send(404, { error: { code: 404, message: "Resource Not Found: groupKey" } });
      assert.equal(url.searchParams.get("includeDerivedMembership"), "true");
      return page("members", g.members);
    }
    assert.equal(url.searchParams.get("customer"), "my_customer");
    if (p === "/users") return page("users", this.users);
    page("groups", this.groups.map(({ members: _members, ...g }) => g));
  }
}
