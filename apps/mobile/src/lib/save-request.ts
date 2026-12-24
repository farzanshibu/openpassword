/**
 * "Save to OpenPassword" requests from the Android autofill service / Credential Manager provider and the iOS
 * AutoFill extension (pure, no React Native imports; unit-tested in tests/save-request.test.ts).
 *
 * iOS (26.2+ save-password requests): the extension can't write to the vault (it has no account key), so it queues
 * the login encrypted to the app. When the person already said "Save" there (OpenPassword's sheet, or the system's
 * own save action), `confirmed` is set and the app adds a new login without asking again; it only asks when the save
 * would change a login it already has, or for a generated password whose form never reported a submit.
 */
import { getPassword, getUsername, hostname, itemState, newItem, newWebsite, t, type Item } from "@openpassword/core";
import { registrableDomain } from "./psl";
import type { CardSecret, IdentitySecret } from "./autofill-index";

export interface SaveRequest {
  type: "save";
  kind: "login" | "card" | "identity";
  /** login */
  username?: string;
  password?: string;
  webDomain?: string;
  /** "http" / "https" as the browser reported it */
  webScheme?: string;
  packageName?: string;
  /** SHA-256 of the app's signing certificate (Android), pinned on the androidapp:// link */
  packageCert?: string;
  /** iOS App ID ("<TEAMID>.<bundle id>") of an app without a website (iOS 26.2+): saved as an iosapp:// link */
  iosApp?: string;
  /** card */
  card?: Partial<CardSecret>;
  /** identity / address */
  identity?: Partial<IdentitySecret>;
  title?: string;
  source: "android-autofill" | "android-credential-manager" | "ios-extension";
  /** iOS: the account chosen in the extension ("" / missing: whichever is unlocked) */
  accountId?: string;
  /** iOS: the system's save event — "userInitiated" | "formDidDisappear" | "generatedPasswordFilled" */
  event?: string;
  /** iOS: the person already chose "Save" in the extension (or the system's save action) */
  confirmed?: boolean;
  /** iOS: a generated password filled into a form that hadn't been submitted */
  generated?: boolean;
  /** native queue id (acknowledged once handled) */
  _id?: string;
}

/** the website link a saved login gets: https://<domain>, androidapp://<package>[#sha256=…] or iosapp://<App ID> */
export const urlFor = (r: SaveRequest) =>
  r.webDomain
    ? `${r.webScheme === "http" ? "http" : "https"}://${r.webDomain}`
    : r.packageName
      ? `androidapp://${r.packageName}${r.packageCert ? `#sha256=${r.packageCert}` : ""}`
      : r.iosApp
        ? `iosapp://${r.iosApp}`
        : "";

/** what to call the site or app in questions ("Save this login for {site}?") */
export const siteFor = (r: SaveRequest) => r.webDomain ?? r.packageName ?? (r.iosApp ? r.title || r.iosApp : "");

const lower = (s: string | undefined) => (s ?? "").trim().toLowerCase();

/** Is this website (an item's URL) the site or app the request is for? Same host, or the same registrable domain. */
export function sameSite(url: string, r: SaveRequest): boolean {
  const u = url.trim();
  if (r.iosApp) return u.replace(/\/$/, "") === `iosapp://${r.iosApp}`;
  if (r.packageName) return u.split("#")[0].replace(/\/$/, "") === `androidapp://${r.packageName}`;
  if (!r.webDomain || /^(androidapp|iosapp):/i.test(u)) return false;
  const a = hostname(u).toLowerCase();
  const b = hostname(r.webDomain).toLowerCase();
  if (a === b) return true;
  const ra = registrableDomain(a);
  return !!ra && ra === registrableDomain(b);
}

/** active logins (and passwords) for the request's site or app */
export function loginsFor(r: SaveRequest, items: Item[]): Item[] {
  return items.filter((i) => itemState(i) === "active" && !i.template && (i.category === "LOGIN" || i.category === "PASSWORD") && i.websites.some((w) => sameSite(w.url, r)));
}

export type SaveVerdict = "duplicate" | "new" | "ask";

/**
 * What the app does with an iOS save request without asking:
 *  - "duplicate": a login for the site already has this user name and password (also when the user name is unknown)
 *  - "new":       confirmed by the person, and no login for the site has this user name (or none without one)
 *  - "ask":       everything else — it would change an existing login, or it isn't confirmed: the Save screen
 */
export function classifySave(r: SaveRequest, items: Item[]): SaveVerdict {
  if (r.kind !== "login" || !r.password) return "ask";
  const user = lower(r.username);
  const same = loginsFor(r, items);
  if (same.some((i) => getPassword(i) === r.password && (!user || lower(getUsername(i)) === user))) return "duplicate";
  if (!r.confirmed) return "ask";
  if (same.some((i) => !user || !lower(getUsername(i)) || lower(getUsername(i)) === user)) return "ask";
  return "new";
}

/** The item a request becomes (new login, card or identity) in the given vault. */
export function draftFor(r: SaveRequest, vaultId: string, userId?: string): Item {
  if (r.kind === "card") {
    const it = newItem("CREDIT_CARD", vaultId, userId);
    const set = (label: string, v?: string) => {
      const f = it.sections.flatMap((s) => s.fields).find((x) => x.label === label);
      if (f && v) f.value = v;
    };
    set("cardholder name", r.card?.holder);
    set("number", r.card?.number?.replace(/\s/g, ""));
    set("verification number", r.card?.cvv);
    if (r.card?.expYear && r.card.expMonth) set("expiry date", `${r.card.expYear.length === 2 ? "20" + r.card.expYear : r.card.expYear}-${r.card.expMonth.padStart(2, "0")}`);
    it.title = r.title || t("Credit Card");
    return it;
  }
  if (r.kind === "identity") {
    const it = newItem("IDENTITY", vaultId, userId);
    const fields = it.sections.flatMap((s) => s.fields);
    const set = (label: string, v?: string) => {
      const f = fields.find((x) => x.label === label);
      if (f && v) f.value = v;
    };
    const id = r.identity ?? {};
    set("first name", id.firstName);
    set("last name", id.lastName);
    set("email", id.email);
    set("cell", id.phone);
    set("company", id.company);
    const addr = fields.find((f) => f.type === "address");
    if (addr) addr.address = { street: id.street ?? "", city: id.city ?? "", state: id.state ?? "", zip: id.zip ?? "", country: id.country ?? "" };
    it.title = r.title || [id.firstName, id.lastName].filter(Boolean).join(" ") || t("Identity");
    return it;
  }
  const it = newItem("LOGIN", vaultId, userId);
  const u = it.sections[0].fields.find((f) => f.purpose === "USERNAME");
  const p = it.sections[0].fields.find((f) => f.purpose === "PASSWORD");
  if (u) u.value = r.username ?? "";
  if (p) p.value = r.password ?? "";
  const url = urlFor(r);
  it.websites = url ? [{ ...newWebsite(url) }] : [];
  it.title =
    r.title ||
    (r.webDomain ? hostname(r.webDomain) : r.packageName ? r.packageName.split(".").slice(-2).join(".") : r.iosApp ? (r.iosApp.split(".").pop() ?? r.iosApp) : t("Login"));
  return it;
}
