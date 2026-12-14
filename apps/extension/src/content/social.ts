/**
 * "Sign in with …" in the page: recognising provider sign-in buttons (and the Google Identity Services
 * iframe), whether the page still shows a login UI, the account picked on a provider's own sign-in page,
 * and clicking the site's provider button for a saved sign-in method.
 */
import { SOCIAL_PROVIDERS, providerFromAuthUrl, providerFromHints, type SocialProvider } from "@openpassword/core/social-login";
import { cleanAccount } from "../shared/account.ts";
import { isVisible, passwordFields } from "./fields.ts";

const CLICKABLE = 'button, a[href], [role="button"], input[type="submit"], input[type="button"], input[type="image"]';
const MAX_SCAN = 400;

function hintsOf(el: Element) {
  let text = ((el as HTMLElement).innerText ?? el.textContent ?? "").replace(/\s+/g, " ").trim();
  if (!text)
    text =
      Array.from(el.querySelectorAll("img[alt], svg[aria-label]"))
        .map((i) => i.getAttribute("alt") ?? i.getAttribute("aria-label") ?? "")
        .join(" ")
        .trim() || (el instanceof HTMLInputElement ? el.value : "");
  const attr = (n: string) => el.getAttribute(n) ?? "";
  return {
    text: text.slice(0, 100),
    ariaLabel: attr("aria-label"),
    title: attr("title"),
    id: el.id ?? "",
    className: attr("class"),
    href: el instanceof HTMLAnchorElement ? el.href : "",
    dataProvider: attr("data-provider") || attr("data-social") || attr("data-strategy") || attr("data-connection") || attr("data-idp"),
  };
}

/** the provider of a clicked "Sign in with …" button / link */
export function providerOfClick(target: Element | null): SocialProvider | null {
  const el = target?.closest?.(CLICKABLE);
  return el ? providerFromHints(hintsOf(el)) : null;
}

export interface ProviderButton {
  el: HTMLElement;
  provider: SocialProvider;
  /** a provider's own iframe (e.g. Google Identity Services): can't be clicked from here */
  frame: boolean;
}

/** visible provider sign-in buttons on the page */
export function providerButtons(root: ParentNode = document): ProviderButton[] {
  const out: ProviderButton[] = [];
  let n = 0;
  for (const el of Array.from(root.querySelectorAll<HTMLElement>(CLICKABLE))) {
    if (++n > MAX_SCAN) break;
    if (!isVisible(el)) continue;
    const p = providerFromHints(hintsOf(el));
    if (p) out.push({ el, provider: p, frame: false });
  }
  for (const f of Array.from(root.querySelectorAll<HTMLIFrameElement>("iframe[src]"))) {
    if (!isVisible(f)) continue;
    const p = providerFromHints({ frameSrc: f.src });
    if (p) out.push({ el: f, provider: p, frame: true });
  }
  return out;
}

/** a login form, a password field or provider sign-in buttons are showing */
export const loginUiVisible = () => passwordFields(document).length > 0 || providerButtons().length > 0;

/** waits up to `ms` for the login UI to go away (a site updating itself after a sign-in popup closed) */
export async function waitSignedIn(ms: number): Promise<boolean> {
  const end = Date.now() + ms;
  while (Date.now() < end) {
    if (!loginUiVisible()) return true;
    await new Promise((r) => setTimeout(r, 400));
  }
  return !loginUiVisible();
}

/** this document is a provider's own sign-in / account page (https only) */
export function providerPage(): SocialProvider | null {
  if (location.protocol !== "https:") return null;
  const byUrl = providerFromAuthUrl(location.href);
  if (byUrl) return byUrl;
  const host = location.hostname.toLowerCase();
  return SOCIAL_PROVIDERS.find((p) => p.accountDomains.some((d) => host === d || host.endsWith(`.${d}`))) ?? null;
}

/** On a provider page: the account in an account-chooser entry the person clicked, or an email they typed. */
export function accountFromClick(target: Element | null): string | undefined {
  const chooser = target?.closest?.("[data-identifier], [data-email]");
  return cleanAccount(chooser?.getAttribute("data-identifier") ?? chooser?.getAttribute("data-email") ?? undefined);
}

export function accountFromForm(from: Element | null): string | undefined {
  const scope: ParentNode = (from as HTMLElement | null)?.closest?.("form") ?? document;
  for (const i of Array.from(scope.querySelectorAll<HTMLInputElement>('input[type="email"], input[autocomplete~="username"], input[autocomplete~="email"], input[name="identifier"]'))) {
    const a = cleanAccount(i.value);
    if (a) return a;
  }
  return undefined;
}
