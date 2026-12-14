"use client";
import { desktopBridge } from "./desktop";
import { usePrefs } from "./prefs";
import { toast } from "@/components/ui/toast";
import { t } from "@openpassword/core";

let clearTimer: ReturnType<typeof setTimeout> | null = null;
let lastCopied = "";

/** Copy, then clear the clipboard after the configured delay (if it still holds what we copied). */
export async function copyText(value: string, label = t("Copied"), opts: { sensitive?: boolean } = {}) {
  const secs = usePrefs.getState().clipboardClearSeconds;
  // In the desktop app, sensitive values are copied by the main process, which clears them on time even when
  // the window doesn't have focus (a page can't read or clear the clipboard then).
  const desktop = opts.sensitive ? desktopBridge()?.clipboard : undefined;
  if (desktop) {
    try {
      await desktop.copySecret(value, secs);
      toast(secs ? t("{label} — clears in {secs}s", { label, secs }) : label, { icon: "copy" });
      return;
    } catch {
      /* older desktop app: fall back to the page clipboard */
    }
  }
  try {
    await navigator.clipboard.writeText(value);
  } catch {
    const ta = document.createElement("textarea");
    ta.value = value;
    document.body.appendChild(ta);
    ta.select();
    document.execCommand("copy");
    ta.remove();
  }
  toast(opts.sensitive && secs ? t("{label} — clears in {secs}s", { label, secs }) : label, { icon: "copy" });
  if (opts.sensitive && secs) {
    lastCopied = value;
    if (clearTimer) clearTimeout(clearTimer);
    clearTimer = setTimeout(async () => {
      try {
        const current = await navigator.clipboard.readText().catch(() => lastCopied);
        if (current === lastCopied) await navigator.clipboard.writeText("");
      } catch {
        /* page not focused; best effort */
      }
      lastCopied = "";
    }, secs * 1000);
  }
}
