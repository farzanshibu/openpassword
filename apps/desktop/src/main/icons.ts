import { session } from "electron";
import { iconDomain } from "@openpassword/core/items";
import { pageEvents } from "./page-bridge.ts";
import { settings, settingsEvents } from "./settings.ts";

/**
 * Website logos for Quick Access, from the server's icon service (GET /api/icons?domain=…, signed-in people
 * only: the request carries the app window's session cookie). Quick Access is a local page that can't (and
 * shouldn't) talk to the server, so the main process fetches the images, checks them, and hands over data: URLs.
 * Cached in memory (and by Chromium's HTTP cache, as the server allows); a 403 means the account turned icons off.
 */
const MAX_BYTES = 200 * 1024;
const TYPES = new Set(["image/png", "image/jpeg", "image/gif", "image/webp", "image/x-icon", "image/vnd.microsoft.icon"]);
const cache = new Map<string, string | null>();
const inflight = new Map<string, Promise<string | null>>();
let disabledUntil = 0;

function sniff(b: Buffer): string | null {
  if (b.subarray(0, 8).equals(Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]))) return "image/png";
  if (b[0] === 0xff && b[1] === 0xd8) return "image/jpeg";
  if (b.subarray(0, 4).toString("latin1") === "GIF8") return "image/gif";
  if (b.subarray(0, 4).toString("latin1") === "RIFF" && b.subarray(8, 12).toString("latin1") === "WEBP") return "image/webp";
  if (b[0] === 0 && b[1] === 0 && b[2] === 1 && b[3] === 0) return "image/x-icon";
  return null;
}

async function fetchIcon(origin: string, domain: string): Promise<string | null> {
  const res = await session.defaultSession.fetch(`${origin}/api/icons?domain=${encodeURIComponent(domain)}`, { credentials: "include", redirect: "error", signal: AbortSignal.timeout(10_000) });
  if (res.status === 403) {
    disabledUntil = Date.now() + 10 * 60_000;
    return null;
  }
  if (!res.ok) return null;
  const declared = (res.headers.get("content-type") ?? "").split(";")[0].trim().toLowerCase();
  const body = Buffer.from(await res.arrayBuffer());
  const real = sniff(body);
  // only raster images whose bytes match an image format (never SVG or anything that could be markup)
  if (!real || body.length > MAX_BYTES || !TYPES.has(declared)) return null;
  return `data:${real};base64,${body.toString("base64")}`;
}

/** Logos for these hosts (as data: URLs; null = none, use the letter tile). */
export async function iconsFor(hosts: unknown): Promise<Record<string, string | null>> {
  const origin = settings().serverUrl;
  const out: Record<string, string | null> = {};
  if (!origin || !Array.isArray(hosts)) return out;
  await Promise.all(
    hosts.slice(0, 60).map(async (h) => {
      if (typeof h !== "string" || h.length > 255) return;
      const domain = iconDomain(`https://${h}`);
      if (!domain) return void (out[h] = null);
      if (cache.has(domain)) return void (out[h] = cache.get(domain)!);
      if (Date.now() < disabledUntil) return void (out[h] = null);
      let p = inflight.get(domain);
      if (!p) {
        p = fetchIcon(origin, domain).catch(() => null);
        inflight.set(domain, p);
      }
      const v = await p;
      inflight.delete(domain);
      if (cache.size > 500) cache.delete(cache.keys().next().value!);
      cache.set(domain, v);
      out[h] = v;
    }),
  );
  return out;
}

export function initIcons() {
  // which sites someone has is nobody else's business: forget on sign-out and when the server changes
  pageEvents.on("state", (s: { phase: string; travelMode?: boolean }, prev: { travelMode?: boolean }) => {
    if (s.phase === "signedOut") cache.clear();
    // Travel Mode: don't keep (even in memory) which sites the hidden vaults have
    if (s.travelMode && !prev.travelMode) cache.clear();
  });
  settingsEvents.on("change", (n: { serverUrl: string | null }, p: { serverUrl: string | null }) => n.serverUrl !== p.serverUrl && cache.clear());
}

export const clearIconCache = () => cache.clear();
export const iconCacheSize = () => cache.size;
