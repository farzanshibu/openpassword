import { allFields, getOtpField, getPassword, getUsername, hostname, primaryUrl } from "./items.ts";
import { msg } from "./i18n/index.ts";
import { signInMethods } from "./social-login.ts";
import type { Strength } from "./strength.ts";
import type { Field, Item, WatchtowerKind } from "./types.ts";

/** Popular sites known to support TOTP two-factor authentication. */
export const TWO_FACTOR_DOMAINS = new Set([
  "google.com", "gmail.com", "youtube.com", "github.com", "gitlab.com", "bitbucket.org", "microsoft.com", "live.com",
  "outlook.com", "office.com", "azure.com", "apple.com", "icloud.com", "amazon.com", "aws.amazon.com", "facebook.com",
  "instagram.com", "twitter.com", "x.com", "linkedin.com", "reddit.com", "discord.com", "slack.com", "zoom.us",
  "dropbox.com", "box.com", "paypal.com", "stripe.com", "coinbase.com", "binance.com", "kraken.com", "robinhood.com",
  "shopify.com", "wordpress.com", "cloudflare.com", "digitalocean.com", "heroku.com", "vercel.com", "netlify.com",
  "npmjs.com", "pypi.org", "docker.com", "atlassian.com", "atlassian.net", "notion.so", "figma.com", "adobe.com",
  "salesforce.com", "hubspot.com", "mailchimp.com", "twitch.tv", "steampowered.com", "epicgames.com", "ea.com",
  "nintendo.com", "playstation.com", "xbox.com", "tiktok.com", "snapchat.com", "pinterest.com", "tumblr.com",
  "yahoo.com", "proton.me", "protonmail.com", "fastmail.com", "zoho.com", "godaddy.com", "namecheap.com",
  "hover.com", "ebay.com", "etsy.com", "wise.com", "revolut.com", "venmo.com", "squareup.com", "intuit.com",
  "quickbooks.intuit.com", "gusto.com", "okta.com", "auth0.com", "openai.com", "anthropic.com", "airbnb.com",
  "uber.com", "lyft.com", "booking.com", "expedia.com", "evernote.com", "trello.com", "asana.com", "linear.app",
]);

export function domainSupports2fa(url: string): boolean {
  const h = hostname(url);
  if (!h) return false;
  const parts = h.split(".");
  for (let i = 0; i < parts.length - 1; i++) {
    if (TWO_FACTOR_DOMAINS.has(parts.slice(i).join("."))) return true;
  }
  return false;
}

export interface Breach {
  domain: string;
  name: string;
  title: string;
  breachDate: string; // YYYY-MM-DD
  addedDate: string;
}

export interface WatchtowerOptions {
  strengthOf: (pw: string) => Strength;
  /** password → number of times seen in breaches (k-anonymity lookups) */
  pwned?: Map<string, number>;
  breaches?: Breach[];
  checkTwoFactor?: boolean;
  checkUnsecured?: boolean;
  now?: number;
}

export interface WatchtowerReport {
  score: number; // 0–1000
  label: "Poor" | "Fair" | "Good" | "Very Good" | "Excellent" | "Fantastic";
  breakdown: { strength: number; security: number; maintenance: number }; // 0–100 each
  alerts: Record<WatchtowerKind, Item[]>;
  breachOf: Map<string, Breach>;
  passwordCount: number;
  /** logins you only sign in to through another account ("Sign in with Google"), which have no password to check */
  socialLoginCount: number;
}

export const WATCHTOWER_META: Record<WatchtowerKind, { title: string; description: string; severity: "high" | "medium" | "low" }> = {
  compromised: {
    title: msg("Compromised Websites"),
    description: msg("These websites have reported a breach since you last changed your password. Change your password now."),
    severity: "high",
  },
  vulnerable: {
    title: msg("Vulnerable Passwords"),
    description: msg("These passwords have appeared in data breaches and are known to attackers. Change them as soon as possible."),
    severity: "high",
  },
  reused: {
    title: msg("Reused Passwords"),
    description: msg("These passwords are used on more than one website. If one is compromised, all of them are."),
    severity: "medium",
  },
  weak: {
    title: msg("Weak Passwords"),
    description: msg("These passwords are easy to guess. Use the password generator to replace them with strong ones."),
    severity: "medium",
  },
  unsecured: {
    title: msg("Unsecured Websites"),
    description: msg("These items use http:// addresses. Information you send to these sites isn't encrypted."),
    severity: "low",
  },
  twoFactor: {
    title: msg("Two-Factor Authentication"),
    description: msg("These websites support two-factor authentication, but you haven't saved a one-time password yet."),
    severity: "low",
  },
  expiring: {
    title: msg("Expiring"),
    description: msg("These items have expired or will expire soon."),
    severity: "low",
  },
  duplicate: {
    title: msg("Duplicate Items"),
    description: msg("These logins have the same website, username and password as another one. Keep one and delete the rest."),
    severity: "low",
  },
};

/**
 * A login you sign in to only through another account ("Sign in with Google") — it has a sign-in method and
 * no password of its own. Its password and two-factor checks belong to the provider account's item instead.
 */
export function isSocialOnlyLogin(item: Item, items?: Record<string, Item>): boolean {
  return item.category === "LOGIN" && !getPassword(item) && signInMethods(item, items).length > 0;
}

export interface Expiry {
  /** ms: the end of that day or month */
  at: number;
  status: "expired" | "soon";
  /** the field's label */
  label: string;
}

function dateEnd(f: Field): number | null {
  if (f.type === "monthYear") {
    const [y, m] = f.value.split("-").map(Number);
    return y && m ? new Date(y, m, 0, 23, 59, 59).getTime() : null; // end of month
  }
  if (f.type === "date") {
    const t = new Date(f.value + "T23:59:59").getTime();
    return Number.isNaN(t) ? null : t;
  }
  return null;
}

/** The first date of an item that has passed or is close enough to warn about (each field's alertDays). */
export function itemExpiry(item: Pick<Item, "sections">, now = Date.now()): Expiry | null {
  let first: Expiry | null = null;
  for (const f of allFields(item)) {
    if (!f.value) continue;
    const days = f.alertDays ?? (/expir|expires|valid until/i.test(f.label) ? 30 : 0);
    if (!(days > 0)) continue;
    const at = dateEnd(f);
    if (at == null || at - now >= days * 864e5 || (first && first.at <= at)) continue;
    first = { at, status: at < now ? "expired" : "soon", label: f.label };
  }
  return first;
}

export const expiryStatus = (item: Item, now = Date.now()): "expired" | "soon" | null => itemExpiry(item, now)?.status ?? null;

export function analyzeWatchtower(items: Item[], o: WatchtowerOptions): WatchtowerReport {
  const now = o.now ?? Date.now();
  const active = items.filter((i) => !i.trashedAt && !i.archivedAt && !i.template);
  const alerts: Record<WatchtowerKind, Item[]> = {
    compromised: [], vulnerable: [], reused: [], weak: [], unsecured: [], twoFactor: [], expiring: [], duplicate: [],
  };
  const breachOf = new Map<string, Breach>();
  const ignored = (i: Item, k: WatchtowerKind) => i.ignoredAlerts?.includes(k);

  const byPassword = new Map<string, Item[]>();
  let strengthSum = 0;
  let pwCount = 0;
  const breachByDomain = new Map<string, Breach>();
  for (const b of o.breaches ?? []) if (b.domain) breachByDomain.set(b.domain.toLowerCase(), b);
  const byId: Record<string, Item> = Object.fromEntries(items.map((i) => [i.id, i]));
  let socialLoginCount = 0;

  for (const item of active) {
    const pw = getPassword(item);
    const socialOnly = isSocialOnlyLogin(item, byId);
    if (socialOnly) socialLoginCount++;
    if (pw) {
      pwCount++;
      const s = o.strengthOf(pw);
      strengthSum += s.level / 6;
      if (s.level <= 2 && !ignored(item, "weak")) alerts.weak.push(item);
      if (o.pwned?.get(pw) && !ignored(item, "vulnerable")) alerts.vulnerable.push(item);
      const list = byPassword.get(pw) ?? [];
      list.push(item);
      byPassword.set(pw, list);
    }
    const urls = item.websites.map((w) => w.url).filter(Boolean);
    if (o.checkUnsecured !== false && urls.some((u) => /^http:\/\//i.test(u) && !/^http:\/\/(localhost|127\.|10\.|192\.168\.)/i.test(u))) {
      if (!ignored(item, "unsecured")) alerts.unsecured.push(item);
    }
    if (o.checkTwoFactor !== false && item.category === "LOGIN" && !socialOnly && !getOtpField(item) && urls.some(domainSupports2fa)) {
      if (!ignored(item, "twoFactor")) alerts.twoFactor.push(item);
    }
    if (expiryStatus(item, now) && !ignored(item, "expiring")) alerts.expiring.push(item);
    if (pw && breachByDomain.size) {
      for (const u of urls) {
        const b = breachByDomain.get(hostname(u));
        if (!b) continue;
        // password last changed before the breach was published → compromised
        const lastChange = passwordChangedAt(item);
        if (lastChange < new Date(b.addedDate || b.breachDate).getTime() && !ignored(item, "compromised")) {
          alerts.compromised.push(item);
          breachOf.set(item.id, b);
        }
        break;
      }
    }
  }
  for (const list of byPassword.values()) {
    const copies = new Map<string, Item[]>();
    for (const i of list) {
      if (i.category !== "LOGIN" || !primaryUrl(i)) continue;
      const key = `${hostname(primaryUrl(i)).toLowerCase()}\n${getUsername(i).trim().toLowerCase()}`;
      copies.set(key, [...(copies.get(key) ?? []), i]);
    }
    for (const same of copies.values()) if (same.length > 1) alerts.duplicate.push(...same.filter((i) => !ignored(i, "duplicate")));
    if (list.length > 1) alerts.reused.push(...list.filter((i) => !ignored(i, "reused")));
  }

  const strength = pwCount ? strengthSum / pwCount : 1;
  const securityIssues = new Set([...alerts.vulnerable, ...alerts.reused, ...alerts.compromised].map((i) => i.id)).size;
  const security = pwCount ? 1 - securityIssues / pwCount : 1;
  const maintIssues = new Set([...alerts.unsecured, ...alerts.twoFactor, ...alerts.expiring].map((i) => i.id)).size;
  const maintenance = active.length ? 1 - maintIssues / active.length : 1;
  const score = Math.round(1000 * (0.5 * strength + 0.35 * security + 0.15 * maintenance));
  const label: WatchtowerReport["label"] =
    score >= 950 ? msg("Fantastic") : score >= 850 ? msg("Excellent") : score >= 700 ? msg("Very Good") : score >= 550 ? msg("Good") : score >= 400 ? msg("Fair") : msg("Poor");
  return {
    score,
    label,
    breakdown: { strength: Math.round(strength * 100), security: Math.round(security * 100), maintenance: Math.round(maintenance * 100) },
    alerts,
    breachOf,
    passwordCount: pwCount,
    socialLoginCount,
  };
}

/** When the password field last changed, based on item history. */
export function passwordChangedAt(item: Item): number {
  const pw = getPassword(item);
  let changed = item.updatedAt;
  for (const v of item.history) {
    if (getPassword(v.snapshot) !== pw) break;
    changed = v.savedAt;
  }
  return Math.min(changed, item.updatedAt);
}
