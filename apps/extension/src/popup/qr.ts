import { parseOtp } from "@openpassword/core";
import { t } from "@openpassword/core/i18n/index";
import jsQR from "jsqr";
import type { Item } from "@openpassword/core";
import { displayHost, fitsWebsites } from "../shared/match.ts";
import { ExtError } from "../shared/messages.ts";

type Region = [x: number, y: number, w: number, h: number];

/** The whole picture first, then overlapping quarters: with several codes on a page, or a small one, the reader needs help. */
export function regions(w: number, h: number): Region[] {
  const out: Region[] = [[0, 0, w, h]];
  for (const parts of [2, 3]) {
    const [rw, rh] = [Math.ceil((w / parts) * 1.35), Math.ceil((h / parts) * 1.35)];
    for (let y = 0; y < parts; y++) for (let x = 0; x < parts; x++) out.push([Math.round(((w - rw) * x) / (parts - 1)), Math.round(((h - rh) * y) / (parts - 1)), rw, rh]);
  }
  return out;
}

/** The first one-time-password setup code in a picture. */
async function readOtp(src: string): Promise<string | null> {
  const bitmap = await createImageBitmap(await (await fetch(src)).blob());
  const canvas = document.createElement("canvas");
  const ctx = canvas.getContext("2d", { willReadFrequently: true })!;
  for (const [x, y, w, h] of regions(bitmap.width, bitmap.height)) {
    // enough pixels to read a code by, few enough to be quick on large screens
    const scale = Math.min(1, 1600 / Math.max(w, h));
    canvas.width = Math.round(w * scale);
    canvas.height = Math.round(h * scale);
    ctx.drawImage(bitmap, x, y, w, h, 0, 0, canvas.width, canvas.height);
    const text = jsQR(ctx.getImageData(0, 0, canvas.width, canvas.height).data, canvas.width, canvas.height)?.data?.trim();
    if (text && /^(otpauth|steam):/i.test(text) && parseOtp(text)) return text;
  }
  return null;
}

/** Scans what the tab shows for a setup QR code of the item's website. The picture is read here and thrown away. */
export async function scanTab(tabId: number, item: Pick<Item, "websites">): Promise<string> {
  const tab = await chrome.tabs.get(tabId).catch(() => null);
  if (!tab?.active) throw new ExtError(t("Switch to the tab with the QR code, then scan again."));
  if (!fitsWebsites(item, tab.url ?? "")) throw new ExtError(t("This page is {host}, which isn't a website of this item. Open its own website to scan the QR code.", { host: displayHost(tab.url ?? "") }));
  let shot: string;
  try {
    shot = await chrome.tabs.captureVisibleTab(tab.windowId, { format: "png" });
  } catch {
    throw new ExtError(t("OpenPassword can't look at this page. Copy the setup key from it instead."));
  }
  const found = await readOtp(shot);
  if (!found) throw new ExtError(t("No one-time password QR code found on the page. Scroll until all of it shows, then scan again."));
  return found;
}
