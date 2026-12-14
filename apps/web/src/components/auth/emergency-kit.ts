"use client";
import { getLocale, t } from "@openpassword/core";
import { KIT_CSS } from "@/lib/inline-assets";
import { uiLocale } from "@/lib/locale";

const esc = (s: string) => s.replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" })[c]!);
/** translated text, escaped; <b> stays bold */
const text = (s: string) => esc(s).replace(/&lt;(\/?)b&gt;/g, "<$1b>");

/**
 * A printable Emergency Kit with the sign-in address, email and Secret Key (password left blank to write by hand).
 * `forWindow`: for a window the app opens itself (it inherits the app's Content-Security-Policy, which allows the
 * kit's stylesheet by hash but no inline event handler), so the Print button gets its handler from the opener.
 */
export function emergencyKitHtml(o: { name: string; email: string; secretKey: string; accountName: string }, forWindow = false) {
  const url = window.location.origin;
  const date = new Date().toLocaleDateString(uiLocale(), { year: "numeric", month: "long", day: "numeric" });
  return `<!doctype html><html lang="${getLocale()}"><head><meta charset="utf-8"><title>${text(t("OpenPassword Emergency Kit"))} — ${esc(o.email)}</title>
<style>${KIT_CSS}</style></head><body><div class="kit">
<div class="brand"><svg width="30" height="30" viewBox="0 0 64 64" aria-hidden="true"><defs><linearGradient id="kit-opw" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#4063f0"/><stop offset="1" stop-color="#353fd6"/></linearGradient></defs><path d="M32,0c31.81,0 32,0.19 32,32c0,31.81 -0.19,32 -32,32c-31.81,0 -32,-0.19 -32,-32c0,-31.81 0.19,-32 32,-32z" fill="url(#kit-opw)"/><path d="M14.37,32c0,-9.74 7.89,-17.63 17.63,-17.63c1.09,0 2.15,0.1 3.19,0.29c0.63,0.11 1.14,0.57 1.33,1.18c0.19,0.61 0.03,1.28 -0.43,1.73c-2.08,2.08 -5.1,5.1 -6.05,6.05c-0.19,0.19 -0.42,0.33 -0.68,0.42c-3.34,1.1 -5.75,4.25 -5.75,7.96c0,4.63 3.75,8.39 8.39,8.39c3.71,0 6.86,-2.41 7.96,-5.75c0.08,-0.25 0.23,-0.49 0.42,-0.68c0.96,-0.96 3.98,-3.98 6.05,-6.05c0.45,-0.45 1.12,-0.62 1.73,-0.43c0.61,0.19 1.06,0.7 1.18,1.33c0.19,1.03 0.29,2.1 0.29,3.19c0,9.74 -7.89,17.63 -17.63,17.63c-9.74,0 -17.63,-7.89 -17.63,-17.63z" fill="#f8fafe"/><path d="M43.4,14.87c2.32,1.44 4.29,3.4 5.73,5.73c0.42,0.68 0.32,1.56 -0.25,2.12c-1.07,1.07 -2.87,2.87 -4.29,4.29c-0.4,0.4 -0.97,0.58 -1.53,0.47c-0.56,-0.1 -1.03,-0.48 -1.26,-1c-0.84,-1.91 -2.38,-3.45 -4.29,-4.29c-0.52,-0.23 -0.89,-0.7 -1,-1.26c-0.1,-0.56 0.07,-1.13 0.47,-1.53c1.42,-1.42 3.22,-3.22 4.29,-4.29c0.56,-0.56 1.44,-0.67 2.12,-0.25z" fill="#b0cbff"/></svg>OpenPassword</div>
<h1>${text(t("Emergency Kit"))}</h1><p class="sub">${text(t("Created for <b>{name}</b> on {date}")).replace("{name}", () => esc(o.name)).replace("{date}", () => esc(date))}</p>
<div class="row"><div class="lab">${text(t("Sign-in address"))}</div><div class="val">${esc(url)}</div></div>
<div class="row"><div class="lab">${text(t("Account"))}</div><div class="val">${esc(o.accountName)}</div></div>
<div class="row"><div class="lab">${text(t("Email address"))}</div><div class="val">${esc(o.email)}</div></div>
<div class="row"><div class="lab">${text(t("Secret Key"))}</div><div class="val sk">${esc(o.secretKey)}</div></div>
<div class="row"><div class="lab">${text(t("Account password (write it down)"))}</div><div class="val blank"></div></div>
<div class="note">${text(t("<b>Keep this somewhere safe.</b> You need your Secret Key and account password to sign in on a new device. Nobody — including the people who run this server — can recover them for you. Print this page or save it to an encrypted drive."))}</div>
<div class="foot"><span>OpenPassword</span><span>${esc(url)}</span></div>
<p class="noprint" style="text-align:center;margin-top:24px"><button ${forWindow ? 'id="print"' : 'onclick="print()"'} style="font:inherit;padding:10px 18px;border-radius:8px;border:0;background:#0d5be9;color:#fff">${text(t("Print Emergency Kit"))}</button></p>
</div></body></html>`;
}

type HtmlPolicy = { createHTML(html: string): string };
let printPolicy: HtmlPolicy | undefined;

/**
 * Writes a printable sheet (built by the app, every value escaped) into a new window of the app and wires up its
 * Print button. The window inherits the app's CSP, which requires Trusted Types for document.write.
 */
export function openPrintWindow(html: string): boolean {
  const w = window.open("", "_blank", "noopener=no");
  if (!w) return false;
  const tt = (window as unknown as { trustedTypes?: { createPolicy(name: string, rules: HtmlPolicy): HtmlPolicy } }).trustedTypes;
  if (tt) printPolicy ??= tt.createPolicy("opw-print", { createHTML: (s) => s });
  w.document.write(printPolicy ? printPolicy.createHTML(html) : html);
  w.document.close();
  w.document.getElementById("print")?.addEventListener("click", () => w.print());
  return true;
}

/** Opens the kit in a new window of the app, to print it. */
export function printEmergencyKit(o: Parameters<typeof emergencyKitHtml>[0]): boolean {
  return openPrintWindow(emergencyKitHtml(o, true));
}

export function downloadEmergencyKit(o: Parameters<typeof emergencyKitHtml>[0]) {
  const blob = new Blob([emergencyKitHtml(o)], { type: "text/html" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = `OpenPassword-Emergency-Kit-${o.email.replace(/[^a-z0-9@.]/gi, "_")}.html`;
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 10_000);
}
