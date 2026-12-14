/**
 * opw scim-bridge — the key-holding half of SCIM provisioning (docs/scim.md).
 *
 * The server can create invitations and suspend people for an identity provider, but it never holds keys, so it
 * can't confirm anyone. This process signs in as the account's provisioner service account and, every interval:
 *  1. gives new SCIM groups a keypair, the group key wrapped to itself and to owners and administrators;
 *  2. confirms people who signed up from a SCIM invitation, wrapping the keys of their SCIM groups to them;
 *  3. wraps group keys for memberships the identity provider added later.
 * It never touches vault keys or items. Keys are held in memory only; a restart signs in again.
 */
import {
  ApiError,
  PROVISIONER_ROLE,
  createSharedKeypair,
  groupAad,
  importPublicKey,
  unwrapVaultKey,
  wrapVaultKey,
  type ApiClient,
  type PublicKeyJwk,
  type ScimPending,
} from "@openpassword/core";
import { parseServiceToken, signInWithCredentials, type UnlockedSession } from "@openpassword/sdk/auth";
import http from "node:http";
import type { Invocation } from "../args.ts";
import { CliError, EXIT, authError, toCliError, usageError } from "../errors.ts";
import { deviceName, newApi } from "../net.ts";
import { out } from "../output.ts";
import { serviceToken } from "../session.ts";
import { VERSION } from "../version.ts";
import { flagStr } from "./common.ts";
import { KeyChangedError, pinSubject, publicKeyFingerprint } from "@openpassword/core";
import { keyTrustFor } from "../keytrust.ts";

export const MIN_INTERVAL = 10;

export interface BridgeStats {
  cycles: number;
  errors: number;
  groupsKeyed: number;
  confirmed: number;
  memberships: number;
  lastSuccessAt: number | null;
  lastError: string | null;
}

type Log = (level: "info" | "warn" | "error", msg: string, fields?: Record<string, unknown>) => void;

/** One JSON line per event on stderr. Ids only: never names, addresses, tokens or keys. */
const jsonLog: Log = (level, msg, fields = {}) => process.stderr.write(JSON.stringify({ time: new Date().toISOString(), level, msg, ...fields }) + "\n");

const message = (e: unknown) => (e instanceof Error ? e.message : String(e));

export class Bridge {
  stats: BridgeStats = { cycles: 0, errors: 0, groupsKeyed: 0, confirmed: 0, memberships: 0, lastSuccessAt: null, lastError: null };
  private session: (UnlockedSession & { api: ApiClient }) | null = null;
  private groupKeys = new Map<string, CryptoKey>();
  private warned = new Set<string>();

  private readonly token: string;
  private readonly server: string | undefined;
  private readonly log: Log;

  constructor(token: string, server: string | undefined, log: Log = jsonLog) {
    this.token = token;
    this.server = server;
    this.log = log;
  }

  private async signIn() {
    if (this.session) return this.session;
    const t = parseServiceToken(this.token);
    const server = (this.server ?? t.url).replace(/\/+$/, "");
    const s = await signInWithCredentials({ server, email: t.email, secretKey: t.secretKey, password: t.password }, deviceName(true));
    const api = newApi(server, s.token);
    if ((s.user.role as string) !== PROVISIONER_ROLE) {
      await api.signout().catch(() => {});
      throw authError("This service account isn't a SCIM bridge account.", "An owner creates one in the admin console: Integrations → SCIM provisioning.");
    }
    this.log("info", "signed in", { server, account: s.account.id });
    return (this.session = { ...s, api });
  }

  /**
   * The key wrapped to one person. A public key that changed since the bridge first saw it gets nothing: someone has to
   * compare it and share the group from the admin console (the server hands out these keys, so it isn't trusted).
   */
  private async wrap(groupKey: CryptoKey, userId: string, jwk: PublicKeyJwk): Promise<string | null> {
    const s = this.session!;
    try {
      await keyTrustFor(s.user.id, s.keys).require(pinSubject.user(userId), userId, jwk, async () => false);
    } catch (e) {
      if (!(e instanceof KeyChangedError)) throw e;
      if (!this.warned.has(jwk.pub)) {
        this.warned.add(jwk.pub);
        this.log("warn", "public key changed: nothing was shared with this person. Compare their fingerprint and share the group from the admin console", { user: userId, fingerprint: await publicKeyFingerprint(jwk) });
      }
      return null;
    }
    return wrapVaultKey(groupKey, await importPublicKey(jwk));
  }

  /** `wrap` for several people, leaving out those whose key changed. */
  private async wrapAll<T extends { userId: string; publicKey: PublicKeyJwk }>(groupKey: CryptoKey, people: T[]) {
    const out: { userId: string; encGroupKey: string }[] = [];
    for (const p of people) {
      const encGroupKey = await this.wrap(groupKey, p.userId, p.publicKey);
      if (encGroupKey) out.push({ userId: p.userId, encGroupKey });
    }
    return out;
  }

  /** Runs `fn`; a failure is logged and counted, and the next item still gets its turn. */
  private async attempt(what: string, fields: Record<string, unknown>, fn: () => Promise<void>) {
    try {
      await fn();
    } catch (e) {
      if (e instanceof ApiError && e.status === 401) throw e;
      // someone else did it between the work list and now
      if (e instanceof ApiError && e.status === 409) return;
      this.stats.errors++;
      this.stats.lastError = `${what}: ${message(e)}`;
      this.log("error", what, { ...fields, error: message(e) });
      throw new CliError(`${what}: ${message(e)}`);
    }
  }

  /** One pass over the server's work list. Throws if anything failed. */
  async cycle(): Promise<void> {
    this.stats.cycles++;
    try {
      const s = await this.signIn();
      let failed: unknown = null;
      const each = async (what: string, fields: Record<string, unknown>, fn: () => Promise<void>) => {
        await this.attempt(what, fields, fn).catch((e) => {
          if (e instanceof ApiError) throw e;
          failed = e;
        });
      };
      let pending: ScimPending = await s.api.scimPending();

      const fresh = pending.groups.filter((g) => !g.publicKey);
      for (const g of fresh) {
        await each("create group keys", { group: g.id }, async () => {
          const kp = await createSharedKeypair(groupAad(g.id));
          const holders = [{ userId: s.user.id, publicKey: s.keyset.publicKey }, ...pending.managers];
          const keys = await this.wrapAll(kp.holderKey, holders);
          await s.api.initGroupKeys(g.id, { publicKey: kp.publicKeyJwk, encPrivateKey: kp.encPrivateKey, keys });
          this.stats.groupsKeyed++;
          this.log("info", "group keys created", { group: g.id });
        });
      }
      if (fresh.length) pending = await s.api.scimPending();

      this.groupKeys.clear();
      for (const g of pending.groups) {
        if (!g.publicKey) continue;
        if (g.myEncGroupKey) {
          await each("open group key", { group: g.id }, async () => {
            this.groupKeys.set(g.id, await unwrapVaultKey(g.myEncGroupKey!, s.keys.privateKey));
          });
        } else if (!this.warned.has(g.id)) {
          this.warned.add(g.id);
          this.log("warn", "no key for this group: an administrator has to share it with the bridge (Integrations → SCIM provisioning)", { group: g.id });
        }
      }

      const confirming = new Set(pending.confirm.map((c) => c.userId));
      for (const c of pending.confirm) {
        await each("confirm person", { user: c.userId }, async () => {
          const mine = c.role === "guest" ? [] : pending.wraps.filter((w) => w.userId === c.userId && this.groupKeys.has(w.groupId));
          const keys: { groupId: string; encGroupKey: string }[] = [];
          for (const w of mine) {
            const encGroupKey = await this.wrap(this.groupKeys.get(w.groupId)!, w.userId, w.publicKey);
            if (encGroupKey) keys.push({ groupId: w.groupId, encGroupKey });
          }
          // a changed key: leave them waiting for an administrator, who can compare it
          if (keys.length < mine.length) return;
          await s.api.confirmMember(c.userId, [], keys);
          this.stats.confirmed++;
          this.stats.memberships += keys.length;
          this.log("info", "person confirmed", { user: c.userId, groups: keys.length });
        });
      }

      for (const [groupId, key] of this.groupKeys) {
        const wraps = pending.wraps.filter((w) => w.groupId === groupId && !confirming.has(w.userId));
        if (!wraps.length) continue;
        await each("add members", { group: groupId }, async () => {
          const keys = await this.wrapAll(key, wraps);
          if (!keys.length) return;
          const g = await s.api.updateGroup(groupId, { keys });
          const added = keys.filter((k) => g.keyHolderIds.includes(k.userId)).length;
          this.stats.memberships += added;
          if (added) this.log("info", "group keys shared", { group: groupId, people: added });
        });
      }
      if (failed) throw failed;
      this.stats.lastSuccessAt = Date.now();
      this.stats.lastError = null;
    } catch (e) {
      // the session ended (expired, or the account was deleted): sign in again next time
      if (e instanceof ApiError && (e.status === 401 || e.status === 403)) this.session = null;
      if (!(e instanceof CliError && e.message === this.stats.lastError)) {
        this.stats.errors++;
        this.stats.lastError = message(e);
        this.log("error", "cycle failed", { error: message(e) });
      }
      throw e;
    }
  }

  async close() {
    await this.session?.api.signout().catch(() => {});
    this.session = null;
    this.groupKeys.clear();
  }

  metrics(): string {
    const s = this.stats;
    const counter = (name: string, help: string, v: number, type = "counter") => `# HELP ${name} ${help}\n# TYPE ${name} ${type}\n${name} ${v}\n`;
    return (
      counter("opw_scim_bridge_cycles_total", "Passes over the server's work list", s.cycles) +
      counter("opw_scim_bridge_errors_total", "Failed operations", s.errors) +
      counter("opw_scim_bridge_groups_keyed_total", "SCIM groups given keys", s.groupsKeyed) +
      counter("opw_scim_bridge_confirmed_total", "People confirmed", s.confirmed) +
      counter("opw_scim_bridge_memberships_total", "Group keys handed to people", s.memberships) +
      counter("opw_scim_bridge_last_success_timestamp_seconds", "Last pass without errors", Math.floor((s.lastSuccessAt ?? 0) / 1000), "gauge")
    );
  }
}

export async function scimBridgeCmd(inv: Invocation): Promise<number> {
  const token = serviceToken();
  if (!token) throw authError("Set OPENPASSWORD_SERVICE_ACCOUNT_TOKEN to the SCIM bridge account's token.", "An owner creates it in the admin console: Integrations → SCIM provisioning.");
  const interval = (inv.flags.interval as number | undefined) ?? (Number(process.env.OPENPASSWORD_BRIDGE_INTERVAL) || 30);
  if (!Number.isFinite(interval) || interval < MIN_INTERVAL) throw usageError(`--interval must be at least ${MIN_INTERVAL} seconds.`);
  const bridge = new Bridge(token, flagStr(inv, "server") ?? (process.env.OPENPASSWORD_SERVER || undefined));

  if (inv.flags.once) {
    try {
      await bridge.cycle();
    } catch (e) {
      throw toCliError(e) ?? e;
    } finally {
      await bridge.close();
    }
    out(JSON.stringify(bridge.stats));
    return EXIT.OK;
  }

  const host = flagStr(inv, "host") ?? "127.0.0.1";
  const port = (inv.flags.port as number | undefined) ?? 8485;
  const started = Date.now();
  const stale = Math.max(3 * interval, 60) * 1000;
  const server = http.createServer((req, res) => {
    const path = new URL(req.url ?? "/", "http://x").pathname;
    const send = (status: number, type: string, body: string) => {
      res.writeHead(status, { "content-type": type, "cache-control": "no-store", "x-content-type-options": "nosniff" });
      res.end(body);
    };
    if (req.method === "GET" && path === "/health") {
      const s = bridge.stats;
      const ok = !!s.lastSuccessAt && Date.now() - s.lastSuccessAt < stale;
      return send(ok ? 200 : 503, "application/json", JSON.stringify({ status: ok ? "ok" : s.lastSuccessAt || Date.now() - started > stale ? "failing" : "starting", version: VERSION, lastSuccessAt: s.lastSuccessAt ? new Date(s.lastSuccessAt).toISOString() : null }));
    }
    if (req.method === "GET" && path === "/metrics") return send(200, "text/plain; version=0.0.4", bridge.metrics());
    send(404, "application/json", '{"error":"not found"}');
  });
  await new Promise<void>((resolve, reject) => {
    server.once("error", (e: NodeJS.ErrnoException) => reject(new CliError(e.code === "EADDRINUSE" ? `Port ${port} is in use.` : e.message, { code: "listen" })));
    server.listen(port, host, () => resolve());
  });
  const addr = server.address() as { port: number };
  // the first line on stdout is the health/metrics address
  out(`http://${host.includes(":") ? `[${host}]` : host}:${addr.port}`);
  jsonLog("info", "scim bridge started", { intervalSeconds: interval });

  let stopped = false;
  let wake = () => {};
  const stop = () => {
    stopped = true;
    wake();
  };
  process.once("SIGINT", stop);
  process.once("SIGTERM", stop);
  while (!stopped) {
    await bridge.cycle().catch(() => {}); // logged and counted; try again next time
    if (stopped) break;
    await new Promise<void>((resolve) => {
      const timer = setTimeout(resolve, interval * 1000);
      wake = () => {
        clearTimeout(timer);
        resolve();
      };
    });
  }
  await bridge.close();
  server.close();
  server.closeAllConnections?.();
  return EXIT.OK;
}
