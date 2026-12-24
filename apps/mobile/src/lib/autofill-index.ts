/**
 * The autofill index (pure, no React Native imports, unit-tested in tests/autofill-index.test.ts). The JSON shapes
 * here are the contract with the native readers: modules/opw-autofill/android (Kotlin) and targets/autofill
 * (Swift). See modules/opw-autofill/INDEX_FORMAT.md.
 */
import {
  allFields,
  cardLast4,
  detectCardType,
  fieldByLabel,
  getOtpField,
  getPassword,
  getUsername,
  hostname,
  isAkpJwk,
  isTemplate,
  itemState,
  normalizeUrl,
  signInMethods,
  type Field,
  type Item,
  type PasskeyData,
  t,
} from "@openpassword/core";
import { registrableDomain } from "./psl";


export interface IndexUrl {
  url: string;
  match: "default" | "exact";
  /** registrable domain (eTLD+1, full Public Suffix List); null for a bare public suffix */
  domain: string | null;
}

export interface IndexEntry {
  id: string;
  vaultId: string;
  type: "login" | "card" | "identity";
  title: string;
  subtitle: string;
  username: string;
  urls: IndexUrl[];
  /** Android package names from "androidapp://<package>" websites */
  apps: string[];
  /** signing-certificate SHA-256s pinned on those links ("androidapp://<package>#sha256=AB:CD:…") */
  appCerts?: Record<string, string[]>;
  /** iOS App IDs from "iosapp://<TEAMID>.<bundle id>" websites (logins saved in apps without a website, iOS 26.2+) */
  iosApps?: string[];
  hasPassword: boolean;
  hasOtp: boolean;
  /** `alg` only for post-quantum ones ("ML-DSA-65"…): a device that can't sign with it doesn't offer the passkey */
  passkeys: { credentialId: string; rpId: string; userName: string; userHandle: string; alg?: string }[];
  /** "Sign in with Google · me@gmail.com": shown as a reminder where the OS allows it */
  signIn?: { provider: string; name: string; account: string }[];
  updatedAt: number;
}

export interface IndexMeta {
  v: 1;
  accountId: string;
  accountName: string;
  email: string;
  writtenAt: number;
  /** Android: show item names / usernames in suggestions before unlocking (off by default) */
  previews: boolean;
  /** iOS: register usernames + domains in the system's QuickType identity store (on by default) */
  quickType: boolean;
  entries: IndexEntry[];
}

export interface IndexOptions {
  previews?: boolean;
  quickType?: boolean;
}

/** "androidapp://com.example.app#sha256=AB:CD:…" → package and optional pinned certificate */
export function parseAppLink(url: string): { pkg: string; cert: string | null } | null {
  const m = /^androidapp:\/\/([A-Za-z0-9._]+)\/?(?:#sha256=([0-9A-Fa-f:]{64,95}))?$/.exec(url.trim());
  return m ? { pkg: m[1], cert: m[2] ? m[2].toUpperCase() : null } : null;
}

/** "iosapp://ABCDE12345.com.example.app" → the App ID, as iOS 26.2 names an app in save requests */
export function parseIosAppLink(url: string): string | null {
  const m = /^iosapp:\/\/([A-Za-z0-9][A-Za-z0-9.-]*)\/?$/.exec(url.trim());
  return m ? m[1] : null;
}

export interface CardSecret {
  holder: string;
  number: string;
  cvv: string;
  expMonth: string;
  expYear: string;
  type: string;
}

export interface IdentitySecret {
  firstName: string;
  lastName: string;
  fullName: string;
  email: string;
  phone: string;
  street: string;
  city: string;
  state: string;
  zip: string;
  country: string;
  company: string;
  username: string;
}

/** The private key: P-256 as JWK parts, or the 32-byte seed of an ML-DSA key (all base64url). */
export type PasskeyKeyParts = { d: string; x: string; y: string } | { alg: string; seed: string };

export interface EntrySecret {
  password?: string;
  otp?: string;
  card?: CardSecret;
  identity?: IdentitySecret;
  passkeys?: ({ credentialId: string; rpId: string; userHandle: string; userName: string; signCount: number; /** WebAuthn PRF secrets, on passkeys made with it */ hmac?: PasskeyData["hmac"] } & PasskeyKeyParts)[];
}

export interface IndexSecrets {
  v: 1;
  entries: Record<string, EntrySecret>;
}

const val = (it: Item, ...labels: string[]) => {
  for (const l of labels) {
    const v = fieldByLabel(it, l)?.value;
    if (v) return v;
  }
  return "";
};

/** null for a key no native reader could sign with (damaged, or of a kind that doesn't exist yet) */
function keyParts(pk: PasskeyData): PasskeyKeyParts | null {
  const jwk: unknown = pk.privateKeyJwk;
  if (isAkpJwk(jwk)) return { alg: jwk.alg, seed: jwk.priv };
  const { kty, d, x, y } = pk.privateKeyJwk;
  return (kty ?? "EC") === "EC" && d && x && y ? { d, x, y } : null;
}

/** Builds the autofill index for a set of decrypted items (pure; unit-tested in tests/autofill-index.test.ts). */
export function buildIndex(items: Item[], account: { id: string; name: string; email: string }, now = Date.now(), opts: IndexOptions = {}): { meta: IndexMeta; secrets: IndexSecrets } {
  const entries: IndexEntry[] = [];
  const secrets: Record<string, EntrySecret> = {};
  for (const it of items) {
    if (itemState(it) !== "active" || isTemplate(it)) continue;
    const passkeyFields = allFields(it).filter((f): f is Field & { passkey: PasskeyData } => f.type === "passkey" && !!f.passkey && !!keyParts(f.passkey));
    if (it.category === "LOGIN" || it.category === "PASSWORD" || passkeyFields.length) {
      const urls: IndexUrl[] = [];
      const apps: string[] = [];
      const appCerts: Record<string, string[]> = {};
      const iosApps: string[] = [];
      for (const w of it.websites) {
        if (!w.url || w.autofill === "never") continue;
        const link = parseAppLink(w.url);
        const iosApp = link ? null : parseIosAppLink(w.url);
        if (link) {
          if (!apps.includes(link.pkg)) apps.push(link.pkg);
          if (link.cert) (appCerts[link.pkg] ??= []).push(link.cert);
        } else if (iosApp) {
          if (!iosApps.includes(iosApp)) iosApps.push(iosApp);
        } else {
          const url = normalizeUrl(w.url);
          urls.push({ url, match: w.autofill === "exact" ? "exact" : "default", domain: registrableDomain(hostname(url)) });
        }
      }
      const username = getUsername(it);
      const password = getPassword(it);
      const otp = getOtpField(it)?.value ?? "";
      const methods = signInMethods(it).map((m) => ({ provider: m.provider.id, name: m.provider.name, account: m.account ?? "" }));
      entries.push({
        id: it.id,
        vaultId: it.vaultId,
        type: "login",
        title: it.title || hostname(urls[0]?.url ?? "") || t("Untitled"),
        subtitle: username || (urls[0] ? hostname(urls[0].url) : ""),
        username,
        urls,
        apps,
        ...(Object.keys(appCerts).length ? { appCerts } : {}),
        ...(iosApps.length ? { iosApps } : {}),
        hasPassword: !!password,
        hasOtp: !!otp,
        passkeys: passkeyFields.map((f) => ({ credentialId: f.passkey.credentialId, rpId: f.passkey.rpId, userName: f.passkey.userName, userHandle: f.passkey.userHandle, ...(isAkpJwk(f.passkey.privateKeyJwk) ? { alg: f.passkey.privateKeyJwk.alg } : {}) })),
        ...(methods.length ? { signIn: methods } : {}),
        updatedAt: it.updatedAt,
      });
      const s: EntrySecret = {};
      if (password) s.password = password;
      if (otp) s.otp = otp;
      if (passkeyFields.length)
        s.passkeys = passkeyFields.map((f) => ({
          credentialId: f.passkey.credentialId,
          rpId: f.passkey.rpId,
          userHandle: f.passkey.userHandle,
          userName: f.passkey.userName,
          ...keyParts(f.passkey)!,
          signCount: f.passkey.signCount ?? 0,
          ...(f.passkey.hmac ? { hmac: f.passkey.hmac } : {}),
        }));
      secrets[it.id] = s;
      continue;
    }
    if (it.category === "CREDIT_CARD") {
      const number = val(it, "number").replace(/\s/g, "");
      if (!number) continue;
      const exp = val(it, "expiry date"); // YYYY-MM
      const [y, m] = exp.split("-");
      const type = val(it, "type") || detectCardType(number) || t("Card");
      entries.push({ id: it.id, vaultId: it.vaultId, type: "card", title: it.title || type, subtitle: `${type} •••• ${cardLast4(number)}`, username: "", urls: [], apps: [], hasPassword: false, hasOtp: false, passkeys: [], updatedAt: it.updatedAt });
      secrets[it.id] = { card: { holder: val(it, "cardholder name"), number, cvv: val(it, "verification number"), expMonth: m ?? "", expYear: y ?? "", type } };
      continue;
    }
    if (it.category === "IDENTITY") {
      const first = val(it, "first name");
      const last = val(it, "last name");
      const addr = allFields(it).find((f) => f.type === "address" && f.address)?.address;
      const email = val(it, "email");
      const full = [first, val(it, "initial"), last].filter(Boolean).join(" ");
      entries.push({ id: it.id, vaultId: it.vaultId, type: "identity", title: it.title || full || t("Identity"), subtitle: [full, email].filter(Boolean).join(" · "), username: "", urls: [], apps: [], hasPassword: false, hasOtp: false, passkeys: [], updatedAt: it.updatedAt });
      secrets[it.id] = {
        identity: {
          firstName: first,
          lastName: last,
          fullName: full,
          email,
          phone: val(it, "cell", "default phone", "home", "business"),
          street: addr?.street ?? "",
          city: addr?.city ?? "",
          state: addr?.state ?? "",
          zip: addr?.zip ?? "",
          country: addr?.country ?? "",
          company: val(it, "company"),
          username: val(it, "username"),
        },
      };
    }
  }
  return {
    meta: { v: 1, accountId: account.id, accountName: account.name, email: account.email, writtenAt: now, previews: opts.previews ?? false, quickType: opts.quickType ?? true, entries },
    secrets: { v: 1, entries: secrets },
  };
}

