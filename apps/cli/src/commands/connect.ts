/**
 * opw connect — a small local REST server for secrets automation, for programs that can make an HTTP request but
 * can't run opw or use the SDK.
 *
 * Endpoints are documented in docs/connect.md.
 *
 * Security model:
 *  - It serves the account of the session it was started with (best: a service account token). Keys stay in the
 *    serve process's memory; nothing decrypted is written to disk.
 *  - Every request needs an access token of its own (`opw connect token create`): 256 random bits, shown once.
 *    Only its SHA-256 hash is stored (connect.json, 0600). Tokens are limited to the vaults you name, read-only
 *    unless --write, and can expire; revoking one takes effect on the next request.
 *  - It listens on 127.0.0.1 only. Another address needs --allow-remote and then traffic is plain HTTP: put a TLS
 *    proxy in front.
 *  - Request logs (stderr) show method, path and status — never secret values.
 */
import { newItem, newWebsite, withHistory, type Item, type Vault } from "@openpassword/core";
import { createHash, randomBytes, timingSafeEqual } from "node:crypto";
import http from "node:http";
import type { Invocation } from "../args.ts";
import { applyAssignments, templateAssignments, type ItemTemplate } from "../assign.ts";
import { parseCategory } from "../categories.ts";
import { formatDuration, parseDuration } from "../duration.ts";
import { CliError, EXIT, notFoundError, toCliError, usageError } from "../errors.ts";
import { configPath, readJson, writeJson } from "../files.ts";
import { findItem, findVault } from "../lookup.ts";
import { dim, info, isJson, out, outJson, relTime, table } from "../output.ts";
import { parseRef, resolveRef } from "../refs.ts";
import { itemJson, itemSummaryJson, vaultJson } from "../render.ts";
import { downloadAttachment, flagStr, openCtx } from "./common.ts";
import { hooksFor, tidy } from "./item.ts";

interface ConnectToken {
  id: string;
  name: string;
  /** SHA-256 of the token (hex) */
  hash: string;
  /** vault ids it can use; null: every vault the account can open */
  vaults: string[] | null;
  write: boolean;
  createdAt: number;
  expiresAt: number | null;
}

interface ConnectFile {
  version: 1;
  tokens: ConnectToken[];
}

const FILE = () => configPath("connect.json");
const load = (): ConnectFile => {
  const f = readJson<ConnectFile>(FILE());
  return f?.version === 1 && Array.isArray(f.tokens) ? f : { version: 1, tokens: [] };
};
const sha256 = (s: string) => createHash("sha256").update(s).digest("hex");
export const TOKEN_PREFIX = "opwc_";

// ───────────────────────────── tokens ─────────────────────────────

export async function connectTokenCreateCmd(inv: Invocation) {
  const name = (flagStr(inv, "name") ?? "").trim();
  if (!name) throw usageError("Give the token a --name (what will use it).");
  const vaultQs = (inv.flags.vault as string[] | undefined) ?? [];
  let vaults: string[] | null = null;
  let vaultNames: string[] = [];
  if (vaultQs.length) {
    // check the names now, store ids (names can change)
    const ctx = await openCtx(inv);
    const vs = vaultQs.map((q) => findVault(ctx, q));
    vaults = vs.map((v) => v.id);
    vaultNames = vs.map((v) => v.name);
  }
  const exp = flagStr(inv, "expires-in");
  const token = TOKEN_PREFIX + randomBytes(32).toString("base64url");
  const f = load();
  if (f.tokens.some((t) => t.name === name)) throw usageError(`There's already a token called "${name}".`, `Revoke it first: opw connect token revoke "${name}"`);
  const entry: ConnectToken = { id: randomBytes(6).toString("hex"), name, hash: sha256(token), vaults, write: !!inv.flags.write, createdAt: Date.now(), expiresAt: exp ? Date.now() + parseDuration(exp, "d") : null };
  f.tokens.push(entry);
  writeJson(FILE(), f);
  if (isJson()) return outJson({ id: entry.id, name, token, vaults: vaults ? vaults.map((id, i) => ({ id, name: vaultNames[i] })) : "all", write: entry.write, expiresAt: entry.expiresAt ? new Date(entry.expiresAt).toISOString() : null });
  out(token);
  info(dim(`Token "${name}" (${entry.id}): ${entry.write ? "read & write" : "read-only"}, ${vaults ? `vaults ${vaultNames.join(", ")}` : "every vault"}${entry.expiresAt ? `, expires ${relTime(entry.expiresAt)}` : ""}. It's shown only now; only its hash is stored.`));
}

export async function connectTokenListCmd() {
  const f = load();
  if (isJson()) return outJson(f.tokens.map((t) => ({ id: t.id, name: t.name, vaults: t.vaults ?? "all", write: t.write, createdAt: new Date(t.createdAt).toISOString(), expiresAt: t.expiresAt ? new Date(t.expiresAt).toISOString() : null, expired: !!t.expiresAt && t.expiresAt < Date.now() })));
  if (!f.tokens.length) return info('No access tokens. Create one with "opw connect token create --name …".');
  out(table(["ID", "NAME", "ACCESS", "VAULTS", "CREATED", "EXPIRES"], f.tokens.map((t) => [t.id, t.name, t.write ? "read & write" : "read-only", t.vaults ? `${t.vaults.length} vault${t.vaults.length === 1 ? "" : "s"}` : "all", relTime(t.createdAt), t.expiresAt ? relTime(t.expiresAt) : "never"])));
}

export async function connectTokenRevokeCmd(inv: Invocation) {
  const q = inv.args[0];
  const f = load();
  const t = f.tokens.find((x) => x.id === q || x.name === q);
  if (!t) throw notFoundError(`No access token "${q}".`, 'See "opw connect token list".');
  f.tokens = f.tokens.filter((x) => x !== t);
  writeJson(FILE(), f);
  if (isJson()) return outJson({ revoked: t.id, name: t.name });
  info(`Revoked "${t.name}". Requests with it fail from now on.`);
}

// ───────────────────────────── server ─────────────────────────────

class HttpError extends Error {
  status: number;
  code: string;
  constructor(status: number, code: string, message: string) {
    super(message);
    this.status = status;
    this.code = code;
  }
}

const STATUS: Record<number, number> = { [EXIT.USAGE]: 400, [EXIT.NOT_FOUND]: 404, [EXIT.AUTH]: 503, [EXIT.OFFLINE]: 503, [EXIT.CONFLICT]: 409, [EXIT.ERROR]: 500 };

/** Which token sent this request (constant-time hash comparison); re-read on every request so revoking is immediate. */
function authenticate(req: http.IncomingMessage): ConnectToken {
  const h = req.headers.authorization ?? "";
  const m = /^Bearer\s+(\S+)$/i.exec(h);
  if (!m || !m[1].startsWith(TOKEN_PREFIX)) throw new HttpError(401, "unauthorized", "Send an access token: Authorization: Bearer opwc_…");
  const hash = Buffer.from(sha256(m[1]), "hex");
  const t = load().tokens.find((x) => timingSafeEqual(Buffer.from(x.hash, "hex"), hash));
  if (!t) throw new HttpError(401, "unauthorized", "Unknown or revoked access token.");
  if (t.expiresAt && t.expiresAt < Date.now()) throw new HttpError(401, "expired", "This access token has expired.");
  return t;
}

async function readBody(req: http.IncomingMessage): Promise<unknown> {
  let size = 0;
  const chunks: Buffer[] = [];
  for await (const c of req) {
    size += (c as Buffer).length;
    if (size > 1_000_000) throw new HttpError(413, "too_large", "Request bodies can be up to 1 MB.");
    chunks.push(c as Buffer);
  }
  if (!size) return {};
  try {
    return JSON.parse(Buffer.concat(chunks).toString("utf8"));
  } catch {
    throw new HttpError(400, "invalid_json", "The request body isn't JSON.");
  }
}

export async function connectServeCmd(inv: Invocation): Promise<number> {
  const host = flagStr(inv, "host") ?? "127.0.0.1";
  const loopback = host === "127.0.0.1" || host === "::1" || host === "localhost";
  if (!loopback && !inv.flags["allow-remote"]) throw usageError(`Listening on ${host} would expose your secrets on the network over plain HTTP.`, "Keep the default (127.0.0.1), or add --allow-remote and put a TLS proxy in front.");
  const port = (inv.flags.port as number | undefined) ?? 8484;
  const ttlArg = flagStr(inv, "cache-ttl") ?? "10s";
  const ttl = /^0+(\.0*)?\s*[a-z]*$/i.test(ttlArg.trim()) ? 0 : parseDuration(ttlArg, "s");
  let ctx = await openCtx(inv);
  if (!load().tokens.length) info('There are no access tokens yet: create one with "opw connect token create --name …".');
  let syncedAt = Date.now();
  // one request at a time: syncs and saves never overlap
  let queue: Promise<unknown> = Promise.resolve();
  const serial = <T>(fn: () => Promise<T>) => {
    const p = queue.then(fn, fn);
    queue = p.catch(() => {});
    return p;
  };
  const fresh = async () => {
    if (Date.now() - syncedAt < ttl) return;
    try {
      await ctx.sync(false);
    } catch (e) {
      // a service account session ends after a while (or when the server is restored): sign in again
      if (!(e instanceof CliError && e.exitCode === EXIT.AUTH && ctx.kind === "service")) throw e;
      ctx = await openCtx(inv);
    }
    await ctx.decrypt();
    syncedAt = Date.now();
  };
  const vaultsFor = (t: ConnectToken): Vault[] => ctx.vaults.filter((v) => !t.vaults || t.vaults.includes(v.id));
  const vaultFor = (t: ConnectToken, q: string): Vault => {
    const v = findVault(ctx, q);
    if (t.vaults && !t.vaults.includes(v.id)) throw new HttpError(403, "forbidden", "This access token can't use that vault.");
    return v;
  };
  /** An item by id or name, only ever looked for in the token's vaults. */
  const itemFor = (t: ConnectToken, q: string, vault: string | null): Item => {
    const vaults = vault ? [vaultFor(t, vault)] : vaultsFor(t);
    const ids = new Set(vaults.map((v) => v.id));
    const items = Object.fromEntries(Object.entries(ctx.items).filter(([, i]) => ids.has(i.vaultId)));
    return findItem({ vaults, items }, q, { includeArchived: true });
  };
  const vaultBody = (v: Vault) => vaultJson(v, Object.values(ctx.items).filter((i) => i.vaultId === v.id && !i.trashedAt).length);
  const needWrite = (t: ConnectToken) => {
    if (!t.write) throw new HttpError(403, "read_only", "This access token is read-only.");
  };
  const websites = (urls: NonNullable<ItemTemplate["urls"]>) => urls.map((u) => (typeof u === "string" ? newWebsite(u) : { ...newWebsite(u.url), label: u.label ?? "website" }));

  const handle = async (req: http.IncomingMessage): Promise<{ status: number; body: unknown }> => {
    const url = new URL(req.url ?? "/", "http://localhost");
    const parts = url.pathname.split("/").filter(Boolean).map(decodeURIComponent);
    // no token needed, so it says nothing about the account
    if (req.method === "GET" && url.pathname === "/v1/health") return { status: 200, body: { status: "ok", offline: ctx.offline } };
    const t = authenticate(req);
    await fresh();
    const [version, resource, id, extra] = parts;
    if (version !== "v1" || extra !== undefined) throw new HttpError(404, "not_found", "Unknown endpoint.");
    // secrets
    if (resource === "secrets" && !id) {
      const resolveOne = async (r: string) => {
        const ref = parseRef(r);
        vaultFor(t, ref.vault);
        const v = (await resolveRef({ data: ctx, readFile: (i, f) => downloadAttachment(ctx, i, f) }, ref)).value;
        return typeof v === "string" ? v : new TextDecoder().decode(v);
      };
      if (req.method === "GET") {
        const r = url.searchParams.get("ref");
        if (!r) throw new HttpError(400, "invalid", "Pass ?ref=opw://vault/item/field");
        return { status: 200, body: { reference: r, value: await resolveOne(r) } };
      }
      if (req.method === "POST") {
        const b = (await readBody(req)) as { references?: Record<string, string> };
        if (!b.references || typeof b.references !== "object") throw new HttpError(400, "invalid", 'Send { "references": { "NAME": "opw://…" } }');
        const values: Record<string, string> = {};
        for (const [k, r] of Object.entries(b.references)) {
          try {
            values[k] = await resolveOne(String(r));
          } catch (e) {
            if (e instanceof Error) e.message = `${k}: ${e.message}`;
            throw e;
          }
        }
        return { status: 200, body: { values } };
      }
    }
    if (resource === "vaults" && req.method === "GET") return { status: 200, body: id ? vaultBody(vaultFor(t, id)) : vaultsFor(t).map(vaultBody) };
    if (resource === "items" && !id) {
      const vault = url.searchParams.get("vault");
      if (req.method === "GET") {
        const ids = new Set((vault ? [vaultFor(t, vault)] : vaultsFor(t)).map((v) => v.id));
        const cat = url.searchParams.get("category");
        const tag = url.searchParams.get("tag");
        const search = url.searchParams.get("search")?.toLowerCase();
        const cats = cat ? cat.split(",").map(parseCategory) : [];
        const items = Object.values(ctx.items)
          .filter((i) => ids.has(i.vaultId) && !i.trashedAt && !i.archivedAt)
          .filter((i) => (!cats.length || cats.includes(i.category)) && (!tag || i.tags.some((x) => x === tag || x.startsWith(tag + "/"))) && (!search || i.title.toLowerCase().includes(search)))
          .sort((a, b) => a.title.localeCompare(b.title));
        return { status: 200, body: items.map((i) => itemSummaryJson(ctx, i)) };
      }
      if (req.method === "POST") {
        needWrite(t);
        const b = (await readBody(req)) as ItemTemplate & { vault?: unknown };
        if (typeof b.vault !== "string" || !b.vault) throw new HttpError(400, "invalid", 'Name the vault for the new item: { "vault": "…" }');
        const v = vaultFor(t, b.vault);
        const item = newItem(parseCategory(b.category ?? "login"), v.id, ctx.user.id);
        item.title = b.title ?? "";
        if (b.urls?.length) item.websites = websites(b.urls);
        item.tags = b.tags ?? [];
        item.notes = b.notes ?? "";
        item.favorite = !!b.favorite;
        await applyAssignments(item, templateAssignments(b), { resolveReference: hooksFor(ctx, () => v.id).resolveReference });
        tidy(item);
        const saved = await ctx.putItem(item, 0);
        return { status: 201, body: await itemJson(ctx, saved, { reveal: true }) };
      }
    }
    if (resource === "items" && id) {
      const item = itemFor(t, id, url.searchParams.get("vault"));
      if (req.method === "GET") return { status: 200, body: await itemJson(ctx, item, { reveal: true }) };
      if (req.method === "PATCH") {
        needWrite(t);
        const b = (await readBody(req)) as ItemTemplate;
        const saved = await ctx.updateItem(item.id, async (cur) => {
          const next = structuredClone(cur);
          if (b.title !== undefined) next.title = b.title;
          if (b.tags) next.tags = b.tags;
          if (b.notes !== undefined) next.notes = b.notes;
          if (b.favorite !== undefined) next.favorite = b.favorite;
          if (b.urls) next.websites = websites(b.urls);
          await applyAssignments(next, templateAssignments(b), { resolveReference: hooksFor(ctx, () => next.vaultId).resolveReference });
          tidy(next);
          return withHistory(cur, { ...next, updatedBy: ctx.user.id }, ctx.user.id);
        });
        return { status: 200, body: await itemJson(ctx, saved, { reveal: true }) };
      }
      if (req.method === "DELETE") {
        needWrite(t);
        await ctx.updateItem(item.id, (cur) => ({ ...cur, trashedAt: Date.now() }));
        return { status: 204, body: null };
      }
    }
    throw new HttpError(404, "not_found", "Unknown endpoint.");
  };

  const server = http.createServer((req, res) => {
    const started = Date.now();
    serial(() => handle(req))
      .then(
        (r) => r,
        (e) => {
          if (e instanceof HttpError) return { status: e.status, body: { error: { code: e.code, message: e.message } } };
          const c = toCliError(e) ?? (e instanceof CliError ? e : null);
          if (c) {
            // the session may have ended: the next request syncs (and signs in again) first
            if (c.exitCode === EXIT.AUTH) syncedAt = 0;
            // what the account isn't allowed to do is 403, not a save conflict
            const status = c.code === "forbidden" ? 403 : (STATUS[c.exitCode] ?? 500);
            return { status, body: { error: { code: c.code, message: c.message } } };
          }
          return { status: 500, body: { error: { code: "error", message: "Internal error" } } };
        },
      )
      .then((r) => {
        res.writeHead(r.status, { "content-type": "application/json", "cache-control": "no-store", "x-content-type-options": "nosniff" });
        res.end(r.body === null ? undefined : JSON.stringify(r.body));
        if (!inv.flags.quiet) process.stderr.write(`${new Date().toISOString()} ${req.method} ${new URL(req.url ?? "/", "http://x").pathname} ${r.status} ${Date.now() - started}ms\n`);
      });
  });
  await new Promise<void>((resolve, reject) => {
    server.once("error", (e: NodeJS.ErrnoException) => reject(new CliError(e.code === "EADDRINUSE" ? `Port ${port} is in use.` : e.message, { code: "listen" })));
    server.listen(port, host, () => resolve());
  });
  const addr = server.address() as { port: number };
  const where = `http://${host.includes(":") ? `[${host}]` : host}:${addr.port}`;
  // the first line on stdout is the address (scripts can read it, e.g. with --port 0)
  out(where);
  info(`opw connect: serving ${ctx.accountInfo.name} (${ctx.kind === "service" ? "service account" : ctx.user.email}) on ${where}. Data is re-synced at most every ${formatDuration(ttl)}. Ctrl-C to stop.`);
  return new Promise<number>((resolve) => {
    const stop = () => {
      server.close();
      server.closeAllConnections?.();
      resolve(EXIT.OK);
    };
    process.once("SIGINT", stop);
    process.once("SIGTERM", stop);
  });
}

