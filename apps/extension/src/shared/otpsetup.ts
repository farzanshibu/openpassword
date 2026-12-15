/**
 * Recognising a one-time-password setup on a page: the otpauth:// link or the "setup key" a site shows next to
 * its QR code. Pure text functions, so they're tested without a browser (otpsetup.test.ts).
 */
import { parseOtp } from "@openpassword/core";

const URI_RE = /otpauth:\/\/totp\/[^\s"'<>]+/i;
/** base32 in groups of four ("ABCD EFGH IJKL MNOP"), 16 to 64 characters, with or without spaces and dashes */
const KEY_RE = /^[A-Za-z2-7]{4}(?:[ -]?[A-Za-z2-7]{4}){3,15}$/;

/** the first valid otpauth://totp/… URI in the text */
export function otpauthIn(text: string): string | null {
  const m = URI_RE.exec(text);
  if (!m) return null;
  const uri = m[0].replace(/[).,;]+$/, "");
  return parseOtp(uri) ? uri : null;
}

/** the text, when all of it is a base32 setup key (normalised: upper case, no spaces) */
export function setupKeyIn(text: string): string | null {
  const s = text.trim();
  if (s.length < 16 || s.length > 80 || !KEY_RE.test(s)) return null;
  const key = s.replace(/[ -]/g, "").toUpperCase();
  return parseOtp(key) ? key : null;
}

/** words around a setup key: a page that isn't about authenticator apps isn't offered anything */
export const SETUP_HINT = /authenticator|two-?factor|2fa|multi-?factor|\bmfa\b|one-?time|totp|setup key|secret key|can['’]?t scan|manual(?:ly)?|scan (?:the |this )?(?:qr|code)/i;
