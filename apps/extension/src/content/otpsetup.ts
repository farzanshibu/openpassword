/**
 * Finds a one-time-password setup on the page: an otpauth:// link, the setup key printed beside a QR code, or the
 * QR code itself (where the browser can read one). The text is only trusted on pages that talk about authenticator
 * apps and have a code field, so ordinary base32-looking text is left alone.
 */
import { SETUP_HINT, otpauthIn, setupKeyIn } from "../shared/otpsetup.ts";
import { isVisible, otpFields } from "./fields.ts";

/** a setup page asks for the first code from the new authenticator, so it has a code field (or a link to scan) */
export function maybeSetupPage(): boolean {
  return !!document.querySelector('a[href^="otpauth:" i]') || otpFields().some((f) => isVisible(f));
}

/** an otpauth:// URI or a base32 key shown as text, in a link or in a (read-only) field */
export function otpInText(): string | null {
  for (const a of document.querySelectorAll<HTMLAnchorElement>('a[href^="otpauth:" i]')) {
    const uri = otpauthIn(a.getAttribute("href") ?? "");
    if (uri) return uri;
  }
  const page = (document.body?.innerText ?? "").slice(0, 30_000);
  const uri = otpauthIn(page);
  if (uri) return uri;
  if (!SETUP_HINT.test(page)) return null;
  let checked = 0;
  for (const el of document.body.querySelectorAll<HTMLElement>("code, kbd, samp, pre, p, span, div, li, td, strong, b, input, textarea")) {
    if (++checked > 1500) break;
    const text = el instanceof HTMLInputElement || el instanceof HTMLTextAreaElement ? (el.readOnly || el.type === "text" ? el.value : "") : el.childElementCount <= 8 ? (el.textContent ?? "") : "";
    if (text.length < 16 || text.length > 80) continue;
    const key = setupKeyIn(text);
    if (key && isVisible(el)) return key;
  }
  return null;
}

interface Detector {
  detect(image: CanvasImageSource): Promise<{ rawValue: string }[]>;
}

/** a QR code in an image or canvas, for browsers with a barcode reader (Chrome on macOS, ChromeOS and Android) */
export async function otpInQr(): Promise<string | null> {
  const Barcode = (globalThis as { BarcodeDetector?: new (o: { formats: string[] }) => Detector }).BarcodeDetector;
  if (!Barcode) return null;
  let detector: Detector;
  try {
    detector = new Barcode({ formats: ["qr_code"] });
  } catch {
    return null;
  }
  for (const el of document.querySelectorAll<HTMLImageElement | HTMLCanvasElement>("img, canvas")) {
    const r = el.getBoundingClientRect();
    if (r.width < 90 || r.height < 90 || r.width > 700 || Math.abs(r.width - r.height) > 24 || !isVisible(el)) continue;
    try {
      for (const code of await detector.detect(el)) {
        const uri = otpauthIn(code.rawValue);
        if (uri) return uri;
      }
    } catch {
      // a cross-origin picture can't be read; skip it
    }
  }
  return null;
}
