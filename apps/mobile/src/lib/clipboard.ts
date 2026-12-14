/**
 * Copy with auto-clear. Secrets are marked sensitive (Android 13+: hidden from the clipboard preview and keyboard
 * suggestions) and, on iOS, local-only (not sent to other devices through Universal Clipboard) with an
 * expiration date so iOS removes them even if OpenPassword is suspended. A timer also clears the clipboard if it
 * still holds what we copied (Android, while the app process runs).
 */
import * as Clipboard from "expo-clipboard";
import { getState } from "./vault";

let timer: ReturnType<typeof setTimeout> | null = null;

export async function copyText(text: string, sensitive = true) {
  const secs = getState().settings.clipboardSeconds;
  await Clipboard.setStringAsync(text, {
    android: { isSensitive: sensitive },
    ios: sensitive ? { localOnly: true, ...(secs > 0 ? { expiresAt: new Date(Date.now() + secs * 1000) } : {}) } : undefined,
  });
  if (timer) clearTimeout(timer);
  if (sensitive && secs > 0) {
    timer = setTimeout(async () => {
      timer = null;
      try {
        if ((await Clipboard.getStringAsync()) === text) await Clipboard.setStringAsync("");
      } catch {
        /* clipboard unavailable in background */
      }
    }, secs * 1000);
  }
}
