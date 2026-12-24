/**
 * "Hide OpenPassword on this page": sites where it shows no badge, menu, sign-in bar or save prompts. Kept in
 * chrome.storage.local as salted SHA-256 hashes of the host, so the choice also applies while OpenPassword is
 * locked without storing a readable list of sites on disk.
 */
import { randomBytes, sha256, toB64 } from "@openpassword/core";
import { displayHost, parseUrl } from "../shared/match.ts";

interface Hidden {
  salt: string;
  hashes: string[];
}
const KEY = "menuHidden";
let cache: Promise<Hidden> | null = null;
const hashes = new Map<string, string>();

function load(): Promise<Hidden> {
  cache ??= chrome.storage.local.get(KEY).then((r) => (r[KEY] as Hidden | undefined) ?? { salt: toB64(randomBytes(16)), hashes: [] });
  return cache;
}

async function hashOf(h: Hidden, host: string): Promise<string> {
  const k = `${h.salt}|${host}`;
  let v = hashes.get(k);
  if (!v) {
    v = toB64(await sha256(k));
    hashes.set(k, v);
  }
  return v;
}

/** the host the choice is about: the tab's top-level page ("www." dropped) */
export const hideHost = (url: string | undefined): string | null => {
  const u = parseUrl(url ?? "");
  return u && /^https?:$/.test(u.protocol) ? displayHost(u.href) : null;
};

export async function isMenuHidden(host: string | null): Promise<boolean> {
  if (!host) return false;
  const h = await load();
  return h.hashes.includes(await hashOf(h, host));
}

export const hiddenCount = async (): Promise<number> => (await load()).hashes.length;

export async function clearHidden(): Promise<void> {
  const next: Hidden = { salt: (await load()).salt, hashes: [] };
  cache = Promise.resolve(next);
  await chrome.storage.local.set({ [KEY]: next });
}

export async function setMenuHidden(host: string, hidden: boolean): Promise<void> {
  const h = await load();
  const v = await hashOf(h, host);
  const next: Hidden = { salt: h.salt, hashes: hidden ? [...new Set([...h.hashes, v])] : h.hashes.filter((x) => x !== v) };
  cache = Promise.resolve(next);
  await chrome.storage.local.set({ [KEY]: next });
}
