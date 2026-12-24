import { dialog } from "electron";
import { isCodeLink, normalizeCodeLink } from "../shared/links.ts";
import { showAppWindow } from "./app-window.ts";
import { testNumber } from "./env.ts";
import { askPage, pageEvents, vaultState } from "./page-bridge.ts";
import { t } from "@openpassword/core/i18n/index";

/**
 * One-time password links (otpauth:), which macOS opens with the app chosen under "Set Up Codes In" and any website may
 * offer. The vault page asks which login the code is for (apps/web/src/components/desktop/add-code.tsx); nothing is
 * saved without that. While OpenPassword is locked, the last link waits in memory, for a few minutes: it holds a secret.
 */
let waiting: string | null = null;
let timer: ReturnType<typeof setTimeout> | null = null;

function wait(otp: string | null) {
  waiting = otp;
  if (timer) clearTimeout(timer);
  timer = otp ? setTimeout(() => wait(null), testNumber("OPENPASSWORD_DESKTOP_TEST_CODE_LINK_MS", 5 * 60_000)) : null;
  timer?.unref();
}

const warn = (detail: string) => dialog.showMessageBox({ type: "warning", message: t("This code can't be added"), detail });

export { isCodeLink };

export async function handleCodeLink(url: string, openApp: () => void): Promise<void> {
  const otp = normalizeCodeLink(url);
  if (!otp) return void (await warn(t("OpenPassword supports time-based one-time passwords. This link is for another kind, or it's damaged.")));
  openApp();
  wait(otp);
  if (vaultState().phase === "unlocked") await deliver();
}

async function deliver() {
  const otp = waiting;
  if (!otp) return;
  wait(null);
  try {
    await askPage({ type: "add-code", otp });
    showAppWindow();
  } catch {
    await warn(t("OpenPassword couldn't ask where to save it. Your server may need an update."));
  }
}

export function initCodeLinks() {
  pageEvents.on("state", (s: { phase: string }, prev: { phase: string }) => {
    if (s.phase === "unlocked" && prev.phase !== "unlocked") void deliver();
  });
}

/** Test hook: is a link still waiting for the vault to be unlocked? */
export const codeLinkWaiting = () => waiting !== null;
