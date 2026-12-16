import "server-only";
import crypto from "node:crypto";
import dns from "node:dns";
import fs from "node:fs";
import http from "node:http";
import https from "node:https";
import net from "node:net";
import path from "node:path";
import { DATA_DIR } from "./db";

/**
 * Website logos for items ("Google" shows Google's own icon). The server fetches a site's touch icon / favicon
 * and caches it, so apps never contact websites themselves. This is the one place where the server learns
 * website names (the domain of an item's website, when an app asks for its logo); accounts can turn it off
 * with the "websiteIcons" policy.
 *
 * Fetching arbitrary hosts from a server needs care (SSRF): only ports 80/443, every connection's address is
 * checked at connect time (so DNS rebinding can't reach private networks), at most 4 redirects, small size
 * limits and short timeouts, and only real raster images (PNG, ICO, JPEG, GIF, WebP) are returned — never SVG
 * or HTML.
 */

const DIR = path.join(DATA_DIR, "icons");
const OK_TTL = 7 * 864e5;
const MISS_TTL = 864e5;
const MAX_IMAGE = 512 * 1024;
const MAX_HTML = 512 * 1024;
const TIMEOUT_MS = 6000;
const MAX_REDIRECTS = 4;
const MAX_CONCURRENT = 6;

export interface Icon {
  type: string;
  body: Buffer;
}

// ───────────────────────────── address checks ─────────────────────────────

const blocked = new net.BlockList();
for (const [net4, bits] of [
  ["0.0.0.0", 8], ["10.0.0.0", 8], ["100.64.0.0", 10], ["127.0.0.0", 8], ["169.254.0.0", 16], ["172.16.0.0", 12],
  ["192.0.0.0", 24], ["192.0.2.0", 24], ["192.88.99.0", 24], ["192.168.0.0", 16], ["198.18.0.0", 15], ["198.51.100.0", 24],
  ["203.0.113.0", 24], ["224.0.0.0", 4], ["240.0.0.0", 4],
] as const) blocked.addSubnet(net4, bits, "ipv4");
for (const [net6, bits] of [
  ["::", 128], ["::1", 128], ["64:ff9b::", 96], ["64:ff9b:1::", 48], ["100::", 64], ["2001::", 23], ["2001:db8::", 32],
  ["2002::", 16], ["fc00::", 7], ["fe80::", 10], ["ff00::", 8],
] as const) blocked.addSubnet(net6, bits, "ipv6");

export function isPublicAddress(address: string): boolean {
  // IPv4-mapped IPv6 (::ffff:10.0.0.1) is checked as the IPv4 address it carries. (Not a BlockList rule: Node
  // checks IPv4 addresses against IPv4-mapped IPv6 rules too, so such a rule would block every IPv4 address.)
  const mapped = address.match(/^::ffff:(\d{1,3}(?:\.\d{1,3}){3})$/i);
  if (mapped) return isPublicAddress(mapped[1]);
  if (/^::ffff:/i.test(address)) return false;
  const v = net.isIP(address);
  if (!v) return false;
  return !blocked.check(address, v === 4 ? "ipv4" : "ipv6");
}

type LookupCb = (err: NodeJS.ErrnoException | null, address: string | dns.LookupAddress[], family?: number) => void;

/** dns.lookup that refuses non-public addresses; used for every connection, so redirects and rebinding are covered. */
function safeLookup(hostname: string, options: dns.LookupOptions, cb: LookupCb) {
  dns.lookup(hostname, { ...options, all: true }, (err, addresses) => {
    if (err) return cb(err, "");
    const list = addresses as dns.LookupAddress[];
    if (!list.length || list.some((a) => !isPublicAddress(a.address))) {
      const e = new Error(`${hostname} doesn't resolve to a public address`) as NodeJS.ErrnoException;
      e.code = "EBLOCKED";
      return cb(e, "");
    }
    if (options.all) cb(null, list);
    else cb(null, list[0].address, list[0].family);
  });
}

// ───────────────────────────── fetching ─────────────────────────────

interface Fetched {
  status: number;
  type: string;
  body: Buffer;
  url: URL;
}

function getOnce(url: URL, accept: string, maxBytes: number): Promise<Fetched & { location?: string }> {
  return new Promise((resolve, reject) => {
    const mod = url.protocol === "https:" ? https : http;
    const req = mod.request(
      url,
      {
        method: "GET",
        lookup: safeLookup as unknown as typeof dns.lookup,
        headers: { accept, "user-agent": "Mozilla/5.0 (compatible; OpenPassword-icons/1.0)", "accept-encoding": "identity" },
        timeout: TIMEOUT_MS,
      },
      (res) => {
        const status = res.statusCode ?? 0;
        if (status >= 300 && status < 400 && res.headers.location) {
          res.resume();
          return resolve({ status, type: "", body: Buffer.alloc(0), url, location: res.headers.location });
        }
        const chunks: Buffer[] = [];
        let size = 0;
        res.on("data", (c: Buffer) => {
          size += c.length;
          if (size > maxBytes) {
            req.destroy(new Error("too large"));
            return;
          }
          chunks.push(c);
        });
        res.on("end", () => resolve({ status, type: String(res.headers["content-type"] ?? "").toLowerCase(), body: Buffer.concat(chunks), url }));
        res.on("error", reject);
      },
    );
    req.on("timeout", () => req.destroy(new Error("timeout")));
    req.on("error", reject);
    req.end();
  });
}

async function get(start: string, accept: string, maxBytes: number): Promise<Fetched | null> {
  let url: URL;
  try {
    url = new URL(start);
  } catch {
    return null;
  }
  for (let hop = 0; hop <= MAX_REDIRECTS; hop++) {
    if (url.protocol !== "https:" && url.protocol !== "http:") return null;
    if (url.port && url.port !== "80" && url.port !== "443") return null;
    if (url.username || url.password) return null;
    let r: Fetched & { location?: string };
    try {
      r = await getOnce(url, accept, maxBytes);
    } catch {
      return null;
    }
    if (!r.location) return r.status >= 200 && r.status < 300 ? r : null;
    try {
      url = new URL(r.location, url);
    } catch {
      return null;
    }
  }
  return null;
}

/** Only real raster images; the declared content type is ignored. */
function sniff(b: Buffer): string | null {
  if (b.length < 64) return null;
  if (b[0] === 0x89 && b.toString("latin1", 1, 4) === "PNG") return "image/png";
  if (b[0] === 0 && b[1] === 0 && b[2] === 1 && b[3] === 0) return "image/x-icon";
  if (b[0] === 0xff && b[1] === 0xd8 && b[2] === 0xff) return "image/jpeg";
  if (b.toString("latin1", 0, 4) === "GIF8") return "image/gif";
  if (b.toString("latin1", 0, 4) === "RIFF" && b.toString("latin1", 8, 12) === "WEBP") return "image/webp";
  return null;
}

interface Candidate {
  href: string;
  score: number;
}

/** <link rel="apple-touch-icon" | "icon" …> in a page, best first (big touch icons, then big PNG icons, then the rest). */
export function iconLinks(html: string, base: URL): Candidate[] {
  const out: Candidate[] = [];
  const head = html.slice(0, MAX_HTML);
  for (const m of head.matchAll(/<link\b[^>]*>/gi)) {
    const tag = m[0];
    const attr = (name: string) => tag.match(new RegExp(`\\b${name}\\s*=\\s*("([^"]*)"|'([^']*)'|([^\\s>]+))`, "i"))?.slice(2).find((x) => x !== undefined) ?? "";
    const rel = attr("rel").toLowerCase();
    const href = attr("href").trim();
    if (!href || !/\bicon\b|apple-touch-icon/.test(rel) || /mask-icon/.test(rel)) continue;
    const type = attr("type").toLowerCase();
    if (type.includes("svg") || /\.svg(\?|#|$)/i.test(href) || href.startsWith("data:")) continue;
    const size = Math.max(0, ...attr("sizes").split(/\s+/).map((s) => Number(s.split(/x/i)[0]) || 0));
    let score = size || 32;
    if (rel.includes("apple-touch-icon")) score += 1000 + (size ? 0 : 180);
    else if (type.includes("png") || /\.png(\?|#|$)/i.test(href)) score += 100;
    try {
      out.push({ href: new URL(href.replace(/&amp;/g, "&"), base).href, score });
    } catch {
      /* bad href */
    }
  }
  return out.sort((a, b) => b.score - a.score);
}

async function discover(domain: string): Promise<Icon | null> {
  const tried = new Set<string>();
  const tryImage = async (href: string): Promise<Icon | null> => {
    if (tried.has(href) || tried.size >= 6) return null;
    tried.add(href);
    const r = await get(href, "image/avif,image/webp,image/png,image/*;q=0.8,*/*;q=0.5", MAX_IMAGE);
    const type = r && sniff(r.body);
    return r && type ? { type, body: r.body } : null;
  };
  for (const host of domain.startsWith("www.") ? [domain] : [domain, `www.${domain}`]) {
    const page = await get(`https://${host}/`, "text/html,application/xhtml+xml", MAX_HTML);
    const base = page?.url ?? new URL(`https://${host}/`);
    if (page && page.type.includes("html")) {
      for (const c of iconLinks(page.body.toString("utf8"), base).slice(0, 4)) {
        const icon = await tryImage(c.href);
        if (icon) return icon;
      }
    }
    for (const p of ["/apple-touch-icon.png", "/favicon.ico"]) {
      const icon = await tryImage(new URL(p, base).href);
      if (icon) return icon;
    }
    if (page) break; // the site answered; www. wouldn't be different
  }
  return null;
}

// ───────────────────────────── cache ─────────────────────────────

interface Meta {
  domain: string;
  ok: boolean;
  type?: string;
  fetchedAt: number;
}

const fileFor = (domain: string) => path.join(DIR, crypto.createHash("sha256").update(domain).digest("hex"));

function cached(domain: string): Icon | null | undefined {
  try {
    const meta = JSON.parse(fs.readFileSync(`${fileFor(domain)}.json`, "utf8")) as Meta;
    if (meta.domain !== domain) return undefined;
    if (Date.now() - meta.fetchedAt > (meta.ok ? OK_TTL : MISS_TTL)) return undefined;
    if (!meta.ok || !meta.type) return null;
    return { type: meta.type, body: fs.readFileSync(`${fileFor(domain)}.bin`) };
  } catch {
    return undefined;
  }
}

/** Whole files only: written aside, then renamed — other server processes may share the data directory. */
function writeWhole(file: string, data: string | Buffer) {
  const tmp = `${file}.${process.pid}-${crypto.randomBytes(4).toString("hex")}.tmp`;
  try {
    fs.writeFileSync(tmp, data);
    fs.renameSync(tmp, file);
  } catch (e) {
    fs.rmSync(tmp, { force: true });
    throw e;
  }
}

function store(domain: string, icon: Icon | null) {
  try {
    fs.mkdirSync(DIR, { recursive: true });
    if (icon) writeWhole(`${fileFor(domain)}.bin`, icon.body);
    const meta: Meta = { domain, ok: !!icon, type: icon?.type, fetchedAt: Date.now() };
    writeWhole(`${fileFor(domain)}.json`, JSON.stringify(meta));
  } catch {
    /* a cache, best effort */
  }
}

interface FetchState {
  inflight: Map<string, Promise<Icon | null>>;
  running: number;
  queue: (() => void)[];
}
const g = globalThis as unknown as { __opwIcons?: FetchState };
const state: FetchState = (g.__opwIcons ??= { inflight: new Map(), running: 0, queue: [] });

async function slot<T>(fn: () => Promise<T>): Promise<T> {
  if (state.running >= MAX_CONCURRENT) await new Promise<void>((r) => state.queue.push(() => r()));
  state.running++;
  try {
    return await fn();
  } finally {
    state.running--;
    state.queue.shift()?.();
  }
}

/** The logo for a domain (cached), or null when the site has none we can use. `fetched` tells whether this call hit the network. */
export async function iconFor(domain: string): Promise<{ icon: Icon | null; fetched: boolean }> {
  const hit = cached(domain);
  if (hit !== undefined) return { icon: hit, fetched: false };
  let p = state.inflight.get(domain);
  if (!p) {
    p = slot(() => discover(domain)).then((icon) => {
      store(domain, icon);
      return icon;
    });
    state.inflight.set(domain, p);
    void p.finally(() => state.inflight.delete(domain));
  }
  return { icon: await p, fetched: true };
}
