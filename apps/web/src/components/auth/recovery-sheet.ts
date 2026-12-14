"use client";
import QRCode from "qrcode";
import { openPrintWindow } from "@/components/auth/emergency-kit";
import { getLocale, t } from "@openpassword/core";
import { KIT_CSS } from "@/lib/inline-assets";
import { uiLocale } from "@/lib/locale";

const esc = (s: string) => s.replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" })[c]!);
/** translated text, escaped; <b> stays bold */
const text = (s: string) => esc(s).replace(/&lt;(\/?)b&gt;/g, "<$1b>");

export interface RecoverySheetInfo {
  name: string;
  email: string;
  accountName: string;
  code: string;
  delayHours: number;
}

/**
 * A printable recovery-code sheet, styled like the Emergency Kit (same stylesheet, which the app's Content-Security-
 * Policy allows by hash). `forWindow`: for a window the app opens itself — no inline event handlers.
 */
export async function recoverySheetHtml(o: RecoverySheetInfo, forWindow = false) {
  const url = window.location.origin;
  const date = new Date().toLocaleDateString(uiLocale(), { year: "numeric", month: "long", day: "numeric" });
  const qr = await QRCode.toDataURL(o.code, { margin: 1, width: 240, errorCorrectionLevel: "M" });
  const groups = o.code.split("-");
  const lines = [groups.slice(0, 3), groups.slice(3, 6), groups.slice(6)].map((g) => g.join(" - ")).join("<br>");
  return `<!doctype html><html lang="${getLocale()}"><head><meta charset="utf-8"><title>${text(t("OpenPassword Recovery Code"))} — ${esc(o.email)}</title>
<style>${KIT_CSS}</style></head><body><div class="kit">
<div class="brand">OpenPassword</div>
<h1>${text(t("Recovery Code"))}</h1><p class="sub">${text(t("Created for <b>{name}</b> on {date}")).replace("{name}", () => esc(o.name)).replace("{date}", () => esc(date))}</p>
<div class="row"><div class="lab">${text(t("Sign-in address"))}</div><div class="val">${esc(url)}</div></div>
<div class="row"><div class="lab">${text(t("Account"))}</div><div class="val">${esc(o.accountName)}</div></div>
<div class="row"><div class="lab">${text(t("Email address"))}</div><div class="val">${esc(o.email)}</div></div>
<div class="row"><div class="lab">${text(t("Recovery code"))}</div><div class="val sk">${lines}</div></div>
<div class="row"><img src="${qr}" width="160" height="160" alt="${text(t("QR code of the recovery code"))}"></div>
<div class="note">${text(
    o.delayHours
      ? t("<b>Keep this apart from your Emergency Kit</b>, somewhere only you can reach. With this code and access to your email inbox, after a {delayHours}-hour wait during which any sign-in cancels it, you can set a new account password and Secret Key if you lose them: choose <b>Can't sign in? → Use a Recovery Code</b> on the sign-in page. Your data stays end-to-end encrypted: the code unlocks your keys on your device. If someone else may have seen this code, replace it in Settings → Security.", { delayHours: o.delayHours })
      : t("<b>Keep this apart from your Emergency Kit</b>, somewhere only you can reach. With this code and access to your email inbox you can set a new account password and Secret Key if you lose them: choose <b>Can't sign in? → Use a Recovery Code</b> on the sign-in page. Your data stays end-to-end encrypted: the code unlocks your keys on your device. If someone else may have seen this code, replace it in Settings → Security."),
  )}</div>
<div class="foot"><span>OpenPassword</span><span>${esc(url)}</span></div>
<p class="noprint"><button ${forWindow ? 'id="print"' : 'onclick="print()"'}>${text(t("Print Recovery Code"))}</button></p>
</div></body></html>`;
}

export async function printRecoverySheet(o: RecoverySheetInfo): Promise<boolean> {
  return openPrintWindow(await recoverySheetHtml(o, true));
}

export async function downloadRecoverySheet(o: RecoverySheetInfo) {
  const blob = new Blob([await recoverySheetHtml(o)], { type: "text/html" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = `OpenPassword-Recovery-Code-${o.email.replace(/[^a-z0-9@.]/gi, "_")}.html`;
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 10_000);
}
