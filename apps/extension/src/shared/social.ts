/**
 * "Sign in with Google / Apple / …" flows: when has someone signed in to a site through a provider, so
 * OpenPassword can offer to remember it? Pure decision logic (unit-tested); the background feeds it what it
 * sees (a click on a provider button, the tab or a popup visiting the provider's sign-in page, the site
 * loading again) and the content script says whether the page still shows a login UI.
 */
import { registrableDomain } from "./match.ts";

/** a flow older than this is forgotten (the person gave up, or it never finished) */
export const FLOW_TTL = 10 * 60_000;

export interface SocialFlow {
  /** the tab the site is in */
  tabId: number;
  siteUrl: string;
  /** the page where the flow started (usually the login page) */
  startUrl: string;
  provider: string;
  startedAt: number;
  /** the person clicked a provider sign-in button (or its Google Identity Services iframe) */
  viaClick: boolean;
  /** the tab, or a popup opened by the site, loaded the provider's sign-in / authorisation page */
  authSeen: boolean;
  /** that popup's tab */
  authTabId?: number;
  /** the account picked on the provider's page, when it could be read there */
  account?: string;
}

export type FlowOutcome = "prompt" | "wait" | "drop";

const parse = (u: string) => {
  try {
    return new URL(u);
  } catch {
    return null;
  }
};

/** the same site: same scheme and registrable domain (login.example.com → app.example.com is fine) */
export function sameSite(a: string, b: string): boolean {
  const x = parse(a);
  const y = parse(b);
  return !!x && !!y && /^https?:$/.test(x.protocol) && x.protocol === y.protocol && registrableDomain(x.hostname) === registrableDomain(y.hostname);
}

/**
 * The site's page is showing (again). `loginUi`: the page still has a login form, a password field or provider
 * sign-in buttons. A visit to the provider's sign-in page followed by a page without login UI means signed in;
 * a provider click alone counts only once the site has moved on to another page.
 */
export function flowOutcome(flow: SocialFlow, pageUrl: string, loginUi: boolean, now = Date.now()): FlowOutcome {
  if (now - flow.startedAt > FLOW_TTL) return "drop";
  if (!sameSite(pageUrl, flow.siteUrl)) return "wait";
  if (loginUi) return "wait";
  if (flow.authSeen) return "prompt";
  const here = parse(pageUrl);
  const start = parse(flow.startUrl);
  if (flow.viaClick && here && start && (here.host !== start.host || here.pathname !== start.pathname)) return "prompt";
  return "wait";
}

export { cleanAccount } from "./account.ts";
