import { ClipboardItem, clipboard } from "electron";

/**
 * Copies from Quick Access go through here so the main process can clear them reliably, whether or not a
 * window has focus: after the configured time, the clipboard is cleared if it still holds what was copied.
 * On macOS, secrets are also marked with org.nspasteboard.ConcealedType so clipboard managers skip them.
 */
let timer: ReturnType<typeof setTimeout> | null = null;
let copied: string | null = null;

const CONCEALED = 'electron application/osclipboard;format="org.nspasteboard.ConcealedType"';

export async function copySecret(text: string, clearSeconds: number) {
  if (clearSeconds > 0 && process.platform === "darwin") {
    try {
      await clipboard.write([new ClipboardItem({ "text/plain": text, [CONCEALED]: "" })]);
    } catch {
      await clipboard.writeText(text);
    }
  } else await clipboard.writeText(text);
  copied = text;
  if (timer) clearTimeout(timer);
  timer = null;
  if (clearSeconds > 0) timer = setTimeout(() => void clearIfStillCopied(), clearSeconds * 1000);
}

export async function clearIfStillCopied() {
  if (timer) clearTimeout(timer);
  timer = null;
  const mine = copied;
  copied = null;
  if (mine === null) return;
  try {
    if ((await clipboard.readText()) === mine) clipboard.clear();
  } catch {
    /* clipboard unavailable */
  }
}

/** Quitting with a secret still on the clipboard: clear it synchronously (the app is about to exit). */
export function clearOnQuit() {
  if (copied !== null) clipboard.clear();
  copied = null;
}
