/**
 * Which sign-ins `sign_in_to_website` may do: the page must be HTTPS (or this machine), match one of the login's
 * websites by the browser extension's own rules (registrable domain, "exact host", "never fill"), and be within
 * what the person allowed. Pure functions, so every rule is unit-tested.
 */
import { isLocalhost, type Item, type Website } from "@openpassword/core";
// one set of matching rules for the extension and agents: a login fills where the extension would offer it
import { displayHost, isLoginLike, itemMatch, matchingLogins, parseUrl, registrableDomain, websiteMatch } from "../../../../extension/src/shared/match.ts";
import type { ProjectSignIn } from "../hook/project.ts";

export { displayHost, isLoginLike, itemMatch, matchingLogins, registrableDomain };

export const DEFAULT_CDP_ENDPOINT = "http://127.0.0.1:9222";

/** What the person starting the server decided (flags on `opw mcp serve`; nothing here comes from the agent). */
export interface SignInSettings {
  /** where the browser's DevTools protocol is served */
  endpoint: string;
  /** sites where a sign-in doesn't need the human's approval each time */
  approvedSites: string[];
  /** whether results may name the account that was signed in */
  showUsername: boolean;
}

const LOOPBACK_V4 = /^127(\.\d{1,3}){3}$/;
export const isLoopback = (host: string) => {
  const h = host.toLowerCase().replace(/^\[|\]$/g, "");
  return isLocalhost(h) || LOOPBACK_V4.test(h) || h === "::1";
};

/**
 * The DevTools endpoint as given by the person (http(s):// or ws(s)://). Plain http and ws only to this machine:
 * passwords travel over this connection.
 */
export function checkEndpoint(raw: string): URL {
  const u = parseUrl(raw.trim());
  if (!u || !["http:", "https:", "ws:", "wss:"].includes(u.protocol)) throw new Error(`"${raw}" isn't a DevTools endpoint: use e.g. ${DEFAULT_CDP_ENDPOINT} or a ws:// URL`);
  if (u.username || u.password) throw new Error("The DevTools endpoint can't contain a user name or password.");
  if ((u.protocol === "http:" || u.protocol === "ws:") && !isLoopback(u.hostname)) {
    throw new Error(`The DevTools endpoint ${u.host} isn't on this machine: use https:// or wss:// for a remote browser.`);
  }
  return u;
}

/** A site as given to --sign-in-site or in agent.json: "example.com", "https://login.example.com", "localhost:3000". */
export function checkSite(raw: string): string {
  const s = raw.trim();
  const u = parseUrl(/^[a-z][a-z0-9+.-]*:\/\//i.test(s) ? s : `https://${s}`);
  if (!u || !u.hostname || (u.pathname !== "/" && u.pathname !== "") || u.search || u.hash || u.username) throw new Error(`"${raw}" isn't a site: give a host name such as example.com`);
  return s;
}

/** Does a page belong to a site? The same rule as a website saved with the default autofill setting: the host and its subdomains. */
export function siteMatches(site: string, pageUrl: string): boolean {
  const page = parseUrl(pageUrl);
  if (!page) return false;
  const w: Website = { id: "", label: "", url: site, autofill: "default" };
  return websiteMatch(w, page) > 0;
}

/** Why a page can't be signed in to at all, or null. HTTPS only, except for this machine. */
export function pageProblem(pageUrl: string): string | null {
  const page = parseUrl(pageUrl);
  if (!page || !/^https?:$/.test(page.protocol)) return `"${pageUrl.slice(0, 200)}" isn't a web page`;
  if (page.protocol === "http:" && !isLoopback(page.hostname)) return `${page.host} isn't using HTTPS, so the password would cross the network unencrypted`;
  return null;
}

/** The site a sign-in approval covers: the registrable domain ("login.example.co.uk" → "example.co.uk"), or the host for local and IP addresses. */
export function approvalSite(pageUrl: string): string {
  const page = parseUrl(pageUrl);
  return page ? registrableDomain(page.hostname) : pageUrl;
}

/** Why `item` can't be filled into `pageUrl`, or null. */
export function itemProblem(item: Item, pageUrl: string): string | null {
  if (!isLoginLike(item)) return "it isn't a login or password item";
  if (item.trashedAt || item.archivedAt) return "it is archived or deleted";
  if (itemMatch(item, pageUrl)) return null;
  const host = displayHost(pageUrl);
  if (item.websites.some((w) => w.url && w.autofill === "never")) {
    const page = parseUrl(pageUrl)!;
    const never = item.websites.filter((w) => w.autofill === "never").some((w) => websiteMatch({ ...w, autofill: "default" }, page) > 0);
    if (never) return `its website for ${host} is set to never fill`;
  }
  return `it isn't saved for ${host}`;
}

/** Does an agent.json entry name this item? Its id, its title, or "vault/title" (case doesn't matter). */
export function itemListed(entries: string[], item: Item, vaultName: string): boolean {
  const eq = (a: string, b: string) => a.trim().toLowerCase() === b.trim().toLowerCase();
  return entries.some((e) => e === item.id || eq(e, item.title) || eq(e, `${vaultName}/${item.title}`) || eq(e, `${item.vaultId}/${item.id}`));
}

/** Why the project's agent.json doesn't allow this sign-in, or null. */
export function projectProblem(limits: ProjectSignIn | undefined, item: Item, vaultName: string, pageUrl: string): string | null {
  if (!limits) return null;
  if (limits.sites.length && !limits.sites.some((s) => siteMatches(s, pageUrl))) return `${displayHost(pageUrl)} isn't in signIn.sites of the project's .openpassword/agent.json`;
  if (limits.items.length && !itemListed(limits.items, item, vaultName)) return "this login isn't in signIn.items of the project's .openpassword/agent.json";
  return null;
}

/** Was this site approved in advance by the person starting the server? */
export const preApproved = (s: SignInSettings, pageUrl: string) => s.approvedSites.some((site) => siteMatches(site, pageUrl));

/** The flags that would approve this site, for the message to the human when nobody can be asked. */
export const approveHint = (pageUrl: string) => `--sign-in-site ${approvalSite(pageUrl)}`;
