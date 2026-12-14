/**
 * Clears copied secrets from the clipboard after 90 seconds, and only if the clipboard still holds what
 * OpenPassword copied (compared by SHA-256, so the secret itself isn't kept).
 *
 * - Chrome: the service worker has no clipboard, so an offscreen document does it.
 * - Firefox: the background page has a DOM; with the clipboardRead / clipboardWrite permissions it reads
 *   and writes the clipboard itself.
 * - Safari: same as Firefox when Safari allows the background page to read the clipboard; when it
 *   doesn't, nothing is cleared (OpenPassword never clears a clipboard it can't check).
 */
import { sha256, toB64 } from "@openpassword/core";
import type { OffscreenMsg } from "../shared/messages.ts";

export const CLIPBOARD_ALARM = "clipboard-clear";
const CLEAR_AFTER_MS = 90_000;

export async function scheduleClear(hash: string) {
  await chrome.storage.session.set({ clipHash: hash });
  await chrome.alarms.create(CLIPBOARD_ALARM, { when: Date.now() + CLEAR_AFTER_MS });
}

let creating: Promise<void> | null = null;

async function ensureOffscreen() {
  const url = chrome.runtime.getURL("offscreen.html");
  const contexts = await chrome.runtime.getContexts({ contextTypes: [chrome.runtime.ContextType.OFFSCREEN_DOCUMENT], documentUrls: [url] });
  if (contexts.length) return;
  creating ??= chrome.offscreen
    .createDocument({ url, reasons: [chrome.offscreen.Reason.CLIPBOARD], justification: "Clear copied passwords from the clipboard" })
    .finally(() => {
      creating = null;
    });
  await creating;
}

/** background pages (Firefox, Safari): read, compare, clear */
async function clearHere(hash: string) {
  let current = "";
  try {
    current = await navigator.clipboard.readText();
  } catch {
    // older engines: paste into a textarea (needs clipboardRead)
    const ta = document.createElement("textarea");
    document.body.append(ta);
    ta.focus();
    document.execCommand("paste");
    current = ta.value;
    ta.remove();
  }
  if (!current || toB64(await sha256(current)) !== hash) return;
  try {
    await navigator.clipboard.writeText("");
  } catch {
    const onCopy = (e: ClipboardEvent) => {
      e.clipboardData?.setData("text/plain", "");
      e.preventDefault();
    };
    document.addEventListener("copy", onCopy);
    document.execCommand("copy");
    document.removeEventListener("copy", onCopy);
  }
}

/** Chrome: the offscreen document reads and clears the clipboard */
async function clearViaOffscreen(hash: string) {
  try {
    await ensureOffscreen();
    await chrome.runtime.sendMessage({ target: "offscreen", type: "clearClipboard", hash } satisfies OffscreenMsg);
  } finally {
    chrome.offscreen.closeDocument().catch(() => {});
  }
}

/** per browser (the other path is left out of the bundle) */
const clear = __TARGET__ === "chrome" ? clearViaOffscreen : clearHere;

export async function clearClipboard() {
  const { clipHash } = (await chrome.storage.session.get("clipHash")) as { clipHash?: string };
  if (!clipHash) return;
  await chrome.storage.session.remove("clipHash");
  try {
    await clear(clipHash);
  } catch (e) {
    console.warn("OpenPassword: couldn't clear the clipboard", e);
  }
}
