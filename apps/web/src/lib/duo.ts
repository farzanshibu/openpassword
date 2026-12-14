"use client";
import { t } from "@openpassword/core";

/**
 * Browser side of a Duo prompt: it opens in its own window while this page waits, so the keys in memory aren't lost.
 * The window is opened in the click itself (pop-up blockers), then pointed at Duo. In the desktop app pop-ups are
 * handed to the system browser instead.
 */
export function openDuoWindow() {
  const w = window.open("about:blank", "openpassword-duo", "popup,width=520,height=720");
  if (w) w.opener = null;
  return {
    go(url: string) {
      if (w && !w.closed) w.location.replace(url);
      else window.open(url, "_blank", "noopener,noreferrer");
    },
    close() {
      if (w && !w.closed) w.close();
    },
  };
}

/** Calls `attempt` every two seconds while it reports the prompt unfinished (returns false), up to five minutes. */
export async function pollDuo(attempt: () => Promise<boolean>, signal: AbortSignal): Promise<void> {
  const until = Date.now() + 5 * 60_000;
  while (!signal.aborted) {
    if (await attempt()) return;
    if (Date.now() > until) throw new Error(t("The Duo prompt wasn't finished in time. Start again."));
    await new Promise((r) => setTimeout(r, 2000));
  }
}
