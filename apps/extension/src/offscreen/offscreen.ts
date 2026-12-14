/** Offscreen document: clears the clipboard if it still holds the secret OpenPassword copied. */
import { sha256, toB64 } from "@openpassword/core";
import type { OffscreenMsg } from "../shared/messages.ts";

function readClipboard(): string {
  const ta = document.createElement("textarea");
  document.body.append(ta);
  ta.focus();
  document.execCommand("paste");
  const v = ta.value;
  ta.remove();
  return v;
}

function writeEmpty() {
  const onCopy = (e: ClipboardEvent) => {
    e.clipboardData?.setData("text/plain", "");
    e.preventDefault();
  };
  document.addEventListener("copy", onCopy);
  document.execCommand("copy");
  document.removeEventListener("copy", onCopy);
}

chrome.runtime.onMessage.addListener((msg: OffscreenMsg, _sender, sendResponse) => {
  if (msg?.target !== "offscreen" || msg.type !== "clearClipboard") return false;
  (async () => {
    const current = readClipboard();
    if (current && toB64(await sha256(current)) === msg.hash) writeEmpty();
  })().then(
    () => sendResponse({ ok: true }),
    () => sendResponse({ ok: false }),
  );
  return true;
});
