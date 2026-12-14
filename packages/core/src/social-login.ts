/**
 * "Sign in with …" (social login): websites where you sign in through another account — Google, Apple,
 * Microsoft, GitHub… — instead of a password. Shared by every app so they recognise the same providers and
 * store the same thing:
 *
 *  - In an item, a sign-in method is a field of type "reference" (label "sign in with") with
 *    `signIn: { provider, account? }` — e.g. { provider: "google", account: "me@gmail.com" } — and optionally
 *    `ref`, the id of the item for that provider account (your Google login), when it's in your vaults.
 *    `value` holds the provider's display name, so older apps and exports still show something sensible.
 *  - The browser extension notices when you leave a site for a provider's sign-in page and come back, and
 *    offers to save that (providerFromAuthUrl / providerFromHints).
 */
import { msg } from "./i18n/index.ts";
import { newId } from "./crypto.ts";
import { hostname } from "./items.ts";
import type { Field, Item } from "./types.ts";

const hostOf = (url: string) => (url.trim() ? hostname(url).toLowerCase() : "");

export interface SocialProvider {
  id: string;
  name: string;
  /** brand colour, for fallback badges */
  color: string;
  /** where this provider's own account lives (for its logo and for finding your account item) */
  accountDomains: string[];
  /** sign-in / authorisation pages: host and a path test */
  auth: { host: RegExp; path?: RegExp }[];
  /** words that name it on "Sign in with …" buttons */
  aliases: string[];
}

export const SOCIAL_PROVIDERS: SocialProvider[] = [
  {
    id: "google",
    name: "Google",
    color: "#4285F4",
    accountDomains: ["google.com", "accounts.google.com", "gmail.com"],
    auth: [{ host: /^accounts\.google\.com$/, path: /^\/(o\/oauth2|signin\/oauth|gsi\/|v3\/signin|AccountChooser|ServiceLogin|InteractiveLogin)/i }],
    aliases: ["google"],
  },
  {
    id: "apple",
    name: "Apple",
    color: "#000000",
    accountDomains: ["apple.com", "appleid.apple.com", "icloud.com", "account.apple.com"],
    auth: [{ host: /^appleid\.apple\.com$/, path: /^\/auth\/(authorize|oauth2)/i }],
    aliases: ["apple"],
  },
  {
    id: "microsoft",
    name: "Microsoft",
    color: "#2F2F2F",
    accountDomains: ["microsoft.com", "live.com", "outlook.com", "login.live.com", "login.microsoftonline.com"],
    auth: [
      { host: /^login\.microsoftonline\.com$/, path: /\/oauth2\//i },
      { host: /^login\.live\.com$/, path: /^\/oauth20_authorize/i },
    ],
    aliases: ["microsoft", "outlook", "office 365", "microsoft 365", "azure ad", "entra"],
  },
  {
    id: "facebook",
    name: "Facebook",
    color: "#0866FF",
    accountDomains: ["facebook.com"],
    auth: [{ host: /^(www\.|m\.|web\.)?facebook\.com$/, path: /^\/(v\d+(\.\d+)?\/)?dialog\/oauth/i }],
    aliases: ["facebook"],
  },
  {
    id: "github",
    name: "GitHub",
    color: "#181717",
    accountDomains: ["github.com"],
    auth: [{ host: /^github\.com$/, path: /^\/login\/oauth\/authorize|^\/login\b.*return_to=%2Flogin%2Foauth/i }],
    aliases: ["github"],
  },
  {
    id: "x",
    name: "X",
    color: "#000000",
    accountDomains: ["x.com", "twitter.com"],
    auth: [
      { host: /^(www\.)?(x|twitter)\.com$/, path: /^\/i\/oauth2\/authorize/i },
      { host: /^api\.(x|twitter)\.com$/, path: /^\/oauth\/(authenticate|authorize)/i },
    ],
    aliases: ["twitter", "x"],
  },
  {
    id: "linkedin",
    name: "LinkedIn",
    color: "#0A66C2",
    accountDomains: ["linkedin.com"],
    auth: [{ host: /^(www\.)?linkedin\.com$/, path: /^\/oauth\/v2\/authorization/i }],
    aliases: ["linkedin"],
  },
  {
    id: "amazon",
    name: "Amazon",
    color: "#FF9900",
    accountDomains: ["amazon.com"],
    auth: [
      { host: /^(www\.)?amazon\.[a-z.]+$/, path: /^\/ap\/oa/i },
      { host: /^na\.account\.amazon\.com$/ },
    ],
    aliases: ["amazon"],
  },
  {
    id: "gitlab",
    name: "GitLab",
    color: "#FC6D26",
    accountDomains: ["gitlab.com"],
    auth: [{ host: /^gitlab\.com$/, path: /^\/oauth\/authorize/i }],
    aliases: ["gitlab"],
  },
  {
    id: "discord",
    name: "Discord",
    color: "#5865F2",
    accountDomains: ["discord.com"],
    auth: [{ host: /^(www\.)?discord\.com$/, path: /^\/(api\/)?oauth2\/authorize/i }],
    aliases: ["discord"],
  },
  {
    id: "slack",
    name: "Slack",
    color: "#4A154B",
    accountDomains: ["slack.com"],
    auth: [{ host: /^slack\.com$/, path: /^\/(openid\/connect|oauth\/v2)\/authorize/i }],
    aliases: ["slack"],
  },
  {
    id: "yahoo",
    name: "Yahoo",
    color: "#6001D2",
    accountDomains: ["yahoo.com"],
    auth: [{ host: /^api\.login\.yahoo\.com$/, path: /^\/oauth2\/request_auth/i }],
    aliases: ["yahoo"],
  },
  {
    id: "twitch",
    name: "Twitch",
    color: "#9146FF",
    accountDomains: ["twitch.tv"],
    auth: [{ host: /^id\.twitch\.tv$/, path: /^\/oauth2\/authorize/i }],
    aliases: ["twitch"],
  },
];

const BY_ID = new Map(SOCIAL_PROVIDERS.map((p) => [p.id, p]));

/** The provider with this id; unknown ids (custom providers) get a neutral description. */
export function socialProvider(id: string): SocialProvider {
  const p = BY_ID.get(id.toLowerCase());
  if (p) return p;
  const name = id.trim() || msg("Another account");
  return { id: name.toLowerCase(), name, color: "#6B6B76", accountDomains: [], auth: [], aliases: [] };
}

/** Is this a provider's sign-in / authorisation page? */
export function providerFromAuthUrl(url: string): SocialProvider | null {
  let u: URL;
  try {
    u = new URL(url);
  } catch {
    return null;
  }
  if (u.protocol !== "https:") return null;
  const host = u.hostname.toLowerCase();
  const path = u.pathname + u.search;
  for (const p of SOCIAL_PROVIDERS) if (p.auth.some((a) => a.host.test(host) && (!a.path || a.path.test(path)))) return p;
  return null;
}

const VERBS = /\b(sign|log)\s*-?\s*(in|on|up)\b|\bcontinue\b|\bconnect\b|\bregister\b|\bjoin\b|\bauthenticate\b|\bproceed\b/;

/**
 * Does a button / link look like "Sign in with <provider>"? Uses the visible text and accessibility label
 * first, then attributes sites commonly use (data-provider, id/class names, the link target, the Google
 * Identity Services iframe).
 */
export function providerFromHints(h: { text?: string; ariaLabel?: string; title?: string; id?: string; className?: string; href?: string; dataProvider?: string; frameSrc?: string }): SocialProvider | null {
  for (const url of [h.href, h.frameSrc]) {
    if (!url) continue;
    const byUrl = providerFromAuthUrl(url);
    if (byUrl) return byUrl;
    if (/accounts\.google\.com\/gsi\//i.test(url)) return BY_ID.get("google")!;
  }
  if (h.dataProvider) {
    const p = matchAlias(h.dataProvider.toLowerCase(), true);
    if (p) return p;
  }
  for (const raw of [h.text, h.ariaLabel, h.title]) {
    const t = (raw ?? "").toLowerCase().replace(/\s+/g, " ").trim();
    if (!t || t.length > 80) continue;
    const p = matchAlias(t, false);
    // "Google" alone on a button is still a social sign-in button; a provider name inside a sentence needs a verb
    if (p && (VERBS.test(t) || t === p.name.toLowerCase() || p.aliases.includes(t))) return p;
  }
  const attrs = `${h.id ?? ""} ${h.className ?? ""}`.toLowerCase();
  if (/(social|oauth|sso|signin|sign-in|login|log-in|auth|provider|btn)/.test(attrs)) {
    const p = matchAlias(attrs, true);
    if (p) return p;
  }
  return null;
}

function matchAlias(text: string, loose: boolean): SocialProvider | null {
  for (const p of SOCIAL_PROVIDERS) {
    for (const a of p.aliases) {
      // "x" only as a whole word on its own ("Continue with X"), never inside attribute soup
      if (a === "x") {
        if (!loose && /\bwith x\b|^x$/.test(text)) return p;
        continue;
      }
      const re = new RegExp(loose ? `(^|[^a-z])${escape(a)}([^a-z]|$)` : `\\b${escape(a)}\\b`);
      if (re.test(text)) return p;
    }
  }
  return null;
}

const escape = (s: string) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

// ───────────────────────────── items ─────────────────────────────

export interface SignInMethod {
  fieldId: string;
  provider: SocialProvider;
  account?: string;
  /** the item for the provider account, when linked */
  ref?: string;
}

/** The sign-in methods saved in an item ("Sign in with Google · me@gmail.com"). */
export function signInMethods(item: Pick<Item, "sections">, items?: Record<string, Item>): SignInMethod[] {
  const out: SignInMethod[] = [];
  for (const s of item.sections) {
    for (const f of s.fields) {
      if (f.type !== "reference" || f.related) continue; // related-item links (related.ts) aren't sign-in methods
      if (f.signIn) {
        out.push({ fieldId: f.id, provider: socialProvider(f.signIn.provider), account: f.signIn.account || undefined, ref: f.ref });
      } else if (f.ref && items?.[f.ref]) {
        // an older "Sign in with" link to another item: work out the provider from that item's website
        const target = items[f.ref];
        const host = hostOf(target.websites[0]?.url ?? "");
        const p = host ? SOCIAL_PROVIDERS.find((x) => x.accountDomains.some((d) => host === d || host.endsWith(`.${d}`))) : undefined;
        out.push({ fieldId: f.id, provider: p ?? socialProvider(target.title || "Another account"), account: usernameOf(target), ref: f.ref });
      }
    }
  }
  return out;
}

export function signInWithField(providerId: string, account?: string, ref?: string): Field {
  const p = socialProvider(providerId);
  return {
    id: newId(),
    type: "reference",
    label: "sign in with",
    value: p.name,
    signIn: { provider: p.id, ...(account ? { account: account.trim() } : {}) },
    ...(ref ? { ref } : {}),
  };
}

const sameAccount = (a?: string, b?: string) => (a ?? "").trim().toLowerCase() === (b ?? "").trim().toLowerCase();

/** Does the item already have this sign-in method (same provider, and same account when both are known)? */
export function hasSignInMethod(item: Pick<Item, "sections">, providerId: string, account?: string, items?: Record<string, Item>): boolean {
  const id = socialProvider(providerId).id;
  return signInMethods(item, items).some((m) => m.provider.id === id && (!m.account || !account || sameAccount(m.account, account)));
}

/** Adds a sign-in method to an item (to its first section). Returns the item unchanged when it's already there. */
export function addSignInMethod(item: Item, providerId: string, account?: string, ref?: string): Item {
  if (hasSignInMethod(item, providerId, account)) return item;
  const field = signInWithField(providerId, account, ref);
  const sections = item.sections.length ? item.sections.map((s, i) => (i === 0 ? { ...s, fields: [...s.fields, field] } : s)) : [{ id: newId(), title: "", fields: [field] }];
  return { ...item, sections };
}

function usernameOf(item: Item): string | undefined {
  for (const s of item.sections) for (const f of s.fields) if (f.purpose === "USERNAME" && f.value) return f.value;
  return undefined;
}

/**
 * Your item for a provider account — e.g. the Google login for me@gmail.com — so a sign-in method can link to
 * it. With no account given, only an unambiguous single match counts.
 */
export function findProviderAccountItem(items: Item[], providerId: string, account?: string): Item | null {
  const p = socialProvider(providerId);
  if (!p.accountDomains.length) return null;
  const candidates = items.filter((it) => {
    if (it.trashedAt || it.category !== "LOGIN") return false;
    return it.websites.some((w) => {
      const host = hostOf(w.url);
      return !!host && p.accountDomains.some((d) => host === d || host.endsWith(`.${d}`));
    });
  });
  if (account) return candidates.find((it) => sameAccount(usernameOf(it), account)) ?? null;
  return candidates.length === 1 ? candidates[0] : null;
}

/** The domain whose logo represents this provider (for site-icon lookups). */
export const providerIconDomain = (p: SocialProvider) => p.accountDomains[0] ?? null;
