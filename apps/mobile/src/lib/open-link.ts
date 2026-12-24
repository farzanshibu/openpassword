/**
 * Acts on links (links.ts) once OpenPassword is unlocked. A link that arrives while it's locked waits in memory only
 * (a one-time password link carries a secret) and is dropped when it isn't used soon.
 */
import { router } from "expo-router";
import { Alert, AppState } from "react-native";
import { t } from "@openpassword/core";
import Native from "../../modules/opw-system";
import { openCode } from "./editor-bridge";
import { parseLink, type LinkAction } from "./links";
import { currentAccount, getState, isUnlocked, switchAccount } from "./vault";

const WAIT_MS = 5 * 60_000;
let waiting: { action: LinkAction; at: number } | null = null;

/** True when the link is one of ours (now open, or waiting for the unlock); false: the router's. */
export function handleLink(url: string): boolean {
  const action = parseLink(url);
  if (!action) return false;
  waiting = { action, at: Date.now() };
  runWaitingLink();
  return true;
}

/** After the start, an unlock, or right away when OpenPassword is open. */
export function runWaitingLink() {
  if (!waiting || getState().phase === "loading") return;
  // an item of another account: the unlock screen has to be for that one
  const account = waiting.action.type === "item" ? waiting.action.account : undefined;
  if (account && account !== currentAccount()?.id && getState().accounts.some((a) => a.id === account)) {
    void switchAccount(account);
    return;
  }
  if (!isUnlocked()) return;
  const { action, at } = waiting;
  waiting = null;
  if (Date.now() - at > WAIT_MS) return;
  // on top of the tabs, not of a half-finished form: those stay where they are
  switch (action.type) {
    case "search":
      return router.navigate({ pathname: "/(tabs)/(search)/search", params: { q: action.query, at: String(at) } } as never);
    case "new":
      return router.push({ pathname: "/new-item", params: { category: action.category } });
    case "generator":
      return router.push("/generator");
    case "item":
      return router.push({ pathname: "/item/[id]", params: { id: action.id } });
    case "code":
      return openCode(action.otp);
    case "badCode":
      return Alert.alert(t("This code can't be added"), t("OpenPassword supports time-based one-time passwords. This link is for another kind, or it's damaged."));
  }
}

async function takeNative() {
  const link = await Native?.takeLink().catch(() => null);
  if (link) handleLink(link);
}

let installed = false;
/** Before the vault's init(): a link the app was started with is known when the first account is chosen. */
export async function installLinkHandling() {
  if (installed || !Native) return;
  installed = true;
  // an App Intent runs while the app is still coming to the front: navigate once it's there
  Native.addListener("onLink", () => AppState.currentState === "active" && void takeNative());
  AppState.addEventListener("change", (s) => s === "active" && void takeNative());
  await takeNative();
}
