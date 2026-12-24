/** Which saved logins belong to a page, honouring each website's autofill behaviour. */
import { allFields, getOtpField, getPassword, getUsername, iconDomain, isLocalhost, isTemplate, newWebsite, itemState, normalizeUrl, primaryUrl, type Item, type Website } from "@openpassword/core";
import { isOwnSubdomain, isPublicSuffix, registrableDomain } from "./psl.ts";

export { isPublicSuffix, registrableDomain };

export function parseUrl(url: string): URL | null {
  try {
    return new URL(url);
  } catch {
    return null;
  }
}

const stripWww = (h: string) => h.toLowerCase().replace(/^www\./, "");

/** Hostname to show for a page or website ("www." dropped). */
export function displayHost(url: string): string {
  const u = parseUrl(url);
  return u ? stripWww(u.hostname) : url;
}

/**
 * The website a newly saved login gets. On a port of its own (nas.example.com:5001) it only fills on that exact host
 * and port: other ports are usually other services.
 */
export function websiteFor(origin: string): Website {
  return { ...newWebsite(origin), label: "website", ...(parseUrl(origin)?.port ? { autofill: "exact" as const } : {}) };
}

export type MatchQuality = 0 | 1 | 2; // 0 = no match, 1 = subdomain, 2 = same host

/**
 * - "never": never suggested or filled automatically
 * - "exact": only the exact host (and port)
 * - "default": the website's host and any of its subdomains ("www." ignored)
 */
export function websiteMatch(w: Website, page: URL): MatchQuality {
  if (!w.url || w.autofill === "never") return 0;
  const site = parseUrl(normalizeUrl(w.url));
  if (!site || !/^https?:$/.test(page.protocol)) return 0;
  // never offer a login saved for https on a plain-http page (except local development hosts)
  if (site.protocol === "https:" && page.protocol === "http:" && !isLocalhost(page.hostname) && page.hostname !== "127.0.0.1") return 0;
  if (w.autofill === "exact") return site.host.toLowerCase() === page.host.toLowerCase() ? 2 : 0;
  const s = stripWww(site.hostname);
  const p = stripWww(page.hostname);
  if (!s) return 0;
  if (p === s) return 2;
  // a website saved as a public suffix itself ("github.io", "co.uk") never covers everyone's sites under it, nor does
  // "azure.com" cover the customers' apps under cloudapp.azure.com
  return isOwnSubdomain(p, s) ? 1 : 0;
}

export function itemMatch(item: Item, pageUrl: string): MatchQuality {
  const page = parseUrl(pageUrl);
  if (!page || isTemplate(item) || itemState(item) !== "active") return 0;
  let best: MatchQuality = 0;
  for (const w of item.websites) {
    const q = websiteMatch(w, page);
    if (q > best) best = q;
  }
  return best;
}

export const isLoginLike = (i: Item) => i.category === "LOGIN" || i.category === "PASSWORD";

/** Logins for a page, best first: same host before subdomain matches, then most recently used/updated. */
export function matchingLogins(items: Iterable<Item>, pageUrl: string, lastUsed: Record<string, number> = {}): Item[] {
  const scored: { item: Item; q: number }[] = [];
  for (const item of items) {
    if (!isLoginLike(item)) continue;
    const q = itemMatch(item, pageUrl);
    if (q) scored.push({ item, q });
  }
  scored.sort(
    (a, b) =>
      b.q - a.q ||
      (lastUsed[b.item.id] ?? 0) - (lastUsed[a.item.id] ?? 0) ||
      b.item.updatedAt - a.item.updatedAt ||
      a.item.title.localeCompare(b.item.title),
  );
  return scored.map((s) => s.item);
}

export interface LoginSummary {
  /** the account it is in (set by the background) */
  accountId?: string;
  id: string;
  title: string;
  username: string;
  hasPassword: boolean;
  hasOtp: boolean;
  hasPasskey: boolean;
  /** domain for the site's logo (null when it has none, e.g. localhost) */
  iconDomain: string | null;
}

export function summarize(item: Item): LoginSummary {
  return {
    id: item.id,
    title: item.title || "Untitled",
    username: getUsername(item),
    hasPassword: !!getPassword(item),
    hasOtp: !!getOtpField(item),
    hasPasskey: allFields(item).some((f) => f.type === "passkey" && f.passkey),
    iconDomain: iconDomain(primaryUrl(item)),
  };
}

/** Passkeys to choose from: favourites first, then the ones used last. */
export function passkeyOrder<T extends { item: Pick<Item, "id" | "favorite" | "updatedAt"> }>(list: readonly T[], lastUsed: Record<string, number>): T[] {
  return [...list].sort(({ item: a }, { item: b }) => Number(!!b.favorite) - Number(!!a.favorite) || (lastUsed[b.id] ?? 0) - (lastUsed[a.id] ?? 0) || b.updatedAt - a.updatedAt);
}

/** Is a page part of one of the item's websites? An item without websites fits any page. */
export function fitsWebsites(item: Pick<Item, "websites">, url: string): boolean {
  const here = parseUrl(url);
  const sites = item.websites.filter((w) => w.url.trim()).map((w) => parseUrl(normalizeUrl(w.url)));
  if (!sites.length) return true;
  return !!here && sites.some((s) => s && (s.hostname === here.hostname || registrableDomain(s.hostname) === registrableDomain(here.hostname)));
}
