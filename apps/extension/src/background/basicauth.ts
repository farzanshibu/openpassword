/**
 * The browser's own sign-in pop-up (HTTP authentication): offers the logins saved for the site that asks.
 *
 * Nothing is ever answered by itself. The person picks a login in our confirmation window, which names the site; Cancel,
 * no matching login, or a locked OpenPassword leave the request to the browser's pop-up, as if we weren't there.
 *
 *  - only for the origin that asks, and only over https (or this computer);
 *  - never for proxies, never for requests a page makes to another site (an image from somewhere else could ask), never
 *    for requests that don't belong to a tab;
 *  - once per request: when the site refuses what was sent, the browser asks again itself.
 *
 * Chrome: webRequest with webRequestAuthProvider. Firefox: webRequestBlocking. Safari has neither.
 */
import { getPassword, getUsername } from "@openpassword/core";
import { mayAnswerAuth } from "../shared/basicauth.ts";
import { displayHost } from "../shared/match.ts";
import { loginsFor, ranking } from "./autofill.ts";
import { S, findItem, phase, ready, synced } from "./session.ts";
import { ask } from "./uiframes.ts";

type Details = chrome.webRequest.OnAuthRequiredDetails & { originUrl?: string };
type Response = chrome.webRequest.BlockingResponse;

/** requests answered already (request ids are unique until the browser quits) */
const KEY = "authAnswered";
async function firstTime(requestId: string): Promise<boolean> {
  const { [KEY]: list = [] } = (await chrome.storage.session.get(KEY)) as { [KEY]?: string[] };
  if (list.includes(requestId)) return false;
  await chrome.storage.session.set({ [KEY]: [...list, requestId].slice(-100) });
  return true;
}

/** a page with several protected parts asks for all of them at once: one question, one answer */
const asking = new Map<string, Promise<Response>>();
/** where the person said no a moment ago */
const refused = new Map<string, number>();
const QUIET = 30_000;

async function choose(tabId: number, origin: string): Promise<Response> {
  const logins = (await ranking(), loginsFor(origin)).filter(({ item }) => getPassword(item));
  if (!logins.length) return {};
  const choices = logins.slice(0, 20).map(({ acc, item }) => ({ id: `${acc.id}/${item.id}`, title: item.title, sub: getUsername(item) }));
  const host = displayHost(origin);
  const a = await ask(tabId, { kind: "signin", title: host, subtitle: "", host, origins: [origin], why: "signin", choices }, [...new Set(logins.map((l) => l.acc.id))]);
  const [accountId, itemId] = (a.ok ? (a.choice ?? "") : "").split("/");
  const held = choices.some((c) => c.id === a.choice) ? findItem(itemId, accountId) : null;
  if (!held) {
    refused.set(`${tabId} ${origin}`, Date.now());
    return {};
  }
  await held.acc.markUsed(itemId);
  held.acc.reportUsage(itemId, "fill", "password");
  return { authCredentials: { username: getUsername(held.item), password: getPassword(held.item) } };
}

async function answer(d: Details): Promise<Response> {
  const origin = mayAnswerAuth(d);
  if (!origin) return {};
  await ready;
  if (!S.settings.basicAuth || phase() !== "unlocked" || !(await firstTime(d.requestId))) return {};
  await synced();
  const key = `${d.tabId} ${origin}`;
  // opening the page again asks again; its other parts don't
  if (d.type !== "main_frame" && Date.now() - (refused.get(key) ?? 0) < QUIET) return {};
  let p = asking.get(key);
  if (!p) {
    p = choose(d.tabId, origin).finally(() => asking.delete(key));
    asking.set(key, p);
  }
  return p;
}

export function listenBasicAuth() {
  if (__TARGET__ === "safari" || !chrome.webRequest?.onAuthRequired) return;
  const filter = { urls: ["https://*/*", "http://*/*"] };
  const safely = (d: Details) => answer(d).catch((e) => (console.error("OpenPassword:", e), {}));
  if (__TARGET__ === "firefox") {
    // Firefox takes a promise
    (chrome.webRequest.onAuthRequired as unknown as { addListener(fn: (d: Details) => Promise<Response>, f: object, x: string[]): void }).addListener(safely, filter, ["blocking"]);
  } else {
    chrome.webRequest.onAuthRequired.addListener(
      (d, callback) => {
        void safely(d).then((r) => callback?.(r));
        return undefined;
      },
      filter,
      ["asyncBlocking"],
    );
  }
}
