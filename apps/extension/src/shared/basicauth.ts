/** Which of the browser's sign-in requests (HTTP authentication) OpenPassword may offer a login for. Unit-tested. */
import { isLocalhost } from "@openpassword/core";
import { parseUrl } from "./match.ts";

export interface AuthRequest {
  url: string;
  isProxy: boolean;
  scheme: string;
  tabId: number;
  type: string;
  /** who made the request: Chrome's `initiator` (an origin), Firefox's `originUrl` */
  initiator?: string;
  originUrl?: string;
}

/** The origin that asks for a login, or null when it's not for us. */
export function mayAnswerAuth(d: AuthRequest): string | null {
  if (d.isProxy || d.tabId < 0 || !/^(basic|digest)$/i.test(d.scheme)) return null;
  const u = parseUrl(d.url);
  if (!u || !(u.protocol === "https:" || (u.protocol === "http:" && (isLocalhost(u.hostname) || u.hostname === "127.0.0.1" || u.hostname === "[::1]")))) return null;
  // the page itself, whoever linked to it; anything a page loads only from its own site
  if (d.type === "main_frame") return u.origin;
  const from = parseUrl(d.initiator ?? d.originUrl ?? "");
  return from?.origin === u.origin ? u.origin : null;
}
