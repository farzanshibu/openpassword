/**
 * Single sign-on in the extension (docs/device-linking.md).
 *
 * 1. `ssoStart` opens the server's SSO start page in a tab with the hash of a secret that stays here. After the
 *    identity provider, the server leaves a one-time HttpOnly cookie in this browser and lands on /sso?mode=extension;
 *    the extension trades the cookie + secret for a session (POST /api/auth/sso/extension). No token is ever in a URL.
 * 2. A trusted browser unlocks with its device key. A new one asks to be approved and follows the code-checked link
 *    (packages/core/src/device-link.ts): the person types the code the approving device shows.
 * 3. A trusted extension can also approve their other new devices.
 */
import {
  ApiError,
  LinkCodeMismatchError,
  LinkProtocolError,
  decryptBytes,
  encryptBytes,
  importAesKey,
  isValidLinkCode,
  jwkThumbprint,
  linkApproverFinish,
  linkApproverStart,
  linkDeviceOpen,
  linkDeviceRespond,
  randomBytes,
  toB64Url,
  unlockKeysetWithSymKey,
  type ApiClient,
  type LinkApproverState,
  type LinkDeviceState,
  type SessionInfo,
  type UnlockedKeyset,
} from "@openpassword/core";
import { ExtError, type ApprovalCheck, type PendingSignIn, type SsoLinkView } from "../shared/messages.ts";
import { deleteDevice, getDevice, putDevice, recordId } from "./devicekeys.ts";
import { S, accountById, accounts, deviceName, finishSso, friendly, newApi, normalizeServerUrl, timedFetch, unlockedAccounts, unreachable, type Account } from "./session.ts";
import { t } from "@openpassword/core/i18n/index";

const session = chrome.storage.session;
const PENDING = "sso";
const WAITING = "ssoLink";
/** how long the identity provider round trip may take (the server's state cookie lasts as long) */
const FLOW_TTL = 10 * 60_000;

/** the tab is at the identity provider */
interface Flow {
  serverUrl: string;
  email: string;
  verifier: string;
  tabId: number | null;
  startedAt: number;
}

/** signed in, waiting for another device (or an administrator) to approve this one */
interface Waiting {
  serverUrl: string;
  email: string;
  session: SessionInfo;
  deviceId: string;
}

const get = async <T>(key: string): Promise<T | null> => ((await session.get(key))[key] as T | undefined) ?? null;
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

export async function ssoStart(input: { serverUrl?: string; email?: string; accountId?: string }): Promise<object> {
  // unlocking: that account's own details, whatever else is sent
  const own = input.accountId ? accountById(input.accountId)?.config : null;
  const serverUrl = own?.email ? own.serverUrl : normalizeServerUrl(input.serverUrl ?? "");
  const email = (own?.email ?? input.email ?? "").trim().toLowerCase();
  if (!/^[^\s@]+@[^\s@]+$/.test(email)) throw new ExtError(t("Enter your email address."));
  await ssoCancel();
  S.ssoError = null;
  const verifier = toB64Url(randomBytes(32));
  const challenge = toB64Url(new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier))));
  const flow: Flow = { serverUrl, email, verifier, tabId: null, startedAt: Date.now() };
  await session.set({ [PENDING]: flow });
  // a blank tab first, so its id is on record before anything can come back to it
  const tab = await chrome.tabs.create({ url: "about:blank" });
  await session.set({ [PENDING]: { ...flow, tabId: tab.id ?? null } });
  const q = new URLSearchParams({ email, client: "extension", challenge });
  await chrome.tabs.update(tab.id!, { url: `${serverUrl}/api/auth/sso/start?${q}` });
  return {};
}

/** The SSO tab navigated: is it back at the server? */
export async function ssoTabUpdated(tabId: number, url: string) {
  const flow = await get<Flow>(PENDING);
  if (!flow || flow.tabId !== tabId) return;
  let u: URL;
  try {
    u = new URL(url);
  } catch {
    return;
  }
  const server = new URL(flow.serverUrl);
  if (u.origin !== server.origin) return;
  const back = u.pathname.endsWith("/sso") && u.searchParams.get("mode") === "extension";
  const error = u.searchParams.get("sso_error");
  if (!back && !error) return;
  // claim it: the same navigation can be reported more than once
  if (finishing) return;
  finishing = true;
  try {
    await session.remove(PENDING);
    if (error) S.ssoError = error.slice(0, 300);
    else if (Date.now() - flow.startedAt > FLOW_TTL) S.ssoError = t("Single sign-on took too long. Try again.");
    else {
      try {
        const unlocked = await collect(flow);
        if (unlocked) await chrome.tabs.remove(tabId).catch(() => {});
        else await chrome.tabs.update(tabId, { url: chrome.runtime.getURL("popup.html?standalone=1") }).catch(() => {});
      } catch (e) {
        S.ssoError = friendly(e, flow.serverUrl).message;
        await chrome.tabs.update(tabId, { url: chrome.runtime.getURL("popup.html?standalone=1") }).catch(() => {});
      }
    }
  } finally {
    finishing = false;
  }
}
let finishing = false;

export async function ssoTabRemoved(tabId: number) {
  const flow = await get<Flow>(PENDING);
  if (flow?.tabId === tabId) await session.remove(PENDING);
}

/** Trades the handoff cookie for a session, then unlocks or asks for approval. True: unlocked. */
async function collect(flow: Flow): Promise<boolean> {
  // the one request that sends cookies: the handoff is bound to this browser by an HttpOnly cookie
  const res = await timedFetch(`${flow.serverUrl}/api/auth/sso/extension`, {
    method: "POST",
    headers: { "content-type": "application/json", "x-opw-client": "1" },
    body: JSON.stringify({ verifier: flow.verifier, deviceName: deviceName() }),
    credentials: "include",
    cache: "no-store",
  });
  if (!res.ok) {
    const data = (await res.json().catch(() => ({}))) as { error?: string; code?: string };
    throw new ApiError(res.status, data.code ?? "error", data.error ?? res.statusText);
  }
  const s = (await res.json()) as SessionInfo;
  if (s.user.email.toLowerCase() !== flow.email) throw new ExtError(t("That sign-in was for a different account."));
  const api = newApi(flow.serverUrl, s.token);
  const id = recordId(flow.serverUrl, s.user.id);
  const rec = await getDevice(id);
  if (rec?.deviceId && rec.key) {
    const r = await api.deviceKey(rec.deviceId).catch((e) => {
      if (e instanceof ApiError && e.status === 404) return null;
      throw e;
    });
    if (r?.state === "trusted" && r.encSymKey) {
      const keys = await decryptBytes(rec.key, r.encSymKey, "OPW-SYM-KEY")
        .then((sym) => unlockKeysetWithSymKey(sym, s.keyset))
        .catch(() => null);
      if (keys) {
        await done(flow.serverUrl, flow.email, s, api, keys);
        return true;
      }
    }
    // removed, or the key no longer opens the account: forget it and ask to be approved again
    await deleteDevice(id);
  }
  if (rec?.pendingId) await api.removeDevice(rec.pendingId).catch(() => {});
  const { id: deviceId } = await api.registerDevice({ name: deviceName() });
  await putDevice({ id, pendingId: deviceId });
  await session.set({ [WAITING]: { serverUrl: flow.serverUrl, email: flow.email, session: s, deviceId } satisfies Waiting });
  answer = null;
  S.ssoWaiting = true;
  return false;
}

async function done(serverUrl: string, email: string, s: SessionInfo, api: ApiClient, keys: UnlockedKeyset) {
  await session.remove(WAITING);
  S.ssoWaiting = false;
  await finishSso(api, { serverUrl, email, session: s, keys });
}

// ───────────────────────────── this browser is being approved ─────────────────────────────

let answer: { deviceId: string; round: number; state: LinkDeviceState } | null = null;
let stepping: Promise<SsoLinkView> | null = null;

/** Follows the link one step (the popup polls this; after a code, so does the background). */
export function ssoLinkPoll(): Promise<SsoLinkView> {
  stepping ??= step().finally(() => (stepping = null));
  return stepping;
}

async function cancelled(w: Waiting, message: string): Promise<SsoLinkView> {
  answer = null;
  const id = recordId(w.serverUrl, w.session.user.id);
  await deleteDevice(id);
  await session.remove(WAITING);
  S.ssoWaiting = false;
  S.ssoError = message;
  await newApi(w.serverUrl, w.session.token).signout().catch(() => {});
  return { kind: "cancelled", message };
}

async function step(): Promise<SsoLinkView> {
  const w = await get<Waiting>(WAITING);
  if (!w) return unlockedAccounts().some((a) => a.config.sso) ? { kind: "unlocked" } : { kind: "cancelled", message: t("This request is no longer valid. Sign in again.") };
  const api = newApi(w.serverUrl, w.session.token);
  let r: Awaited<ReturnType<typeof api.deviceKey>>;
  try {
    r = await api.deviceKey(w.deviceId);
  } catch (e) {
    if (e instanceof ApiError && (e.status === 404 || e.status === 401)) return cancelled(w, t("The request was denied, expired, or the code was entered wrong too many times. Sign in again to start over."));
    if (unreachable(e)) return { kind: "waiting", failures: 0 };
    throw e;
  }
  const link = r.link ?? null;
  const answered = answer && link && answer.deviceId === w.deviceId && answer.round === link.round ? answer : null;
  if (r.state === "approved") {
    // answered by an earlier background that has since stopped: the approval can't be opened any more
    if (!answered || !link?.final) {
      await api.removeDevice(w.deviceId).catch(() => {});
      return cancelled(w, t("The browser closed OpenPassword during the approval, so it can't finish. Sign in again to start over."));
    }
    try {
      const opened = await linkDeviceOpen(answered.state, link.final);
      const me = await api.me();
      if (opened.publicKeyThumbprint !== (await jwkThumbprint(me.keyset.publicKey))) throw new LinkCodeMismatchError(t("The account keys the server sent don't match the approving device's."));
      const keys = await unlockKeysetWithSymKey(opened.symKey, me.keyset);
      const raw = randomBytes(32);
      const key = await importAesKey(raw);
      const wrapped = await encryptBytes(key, opened.symKey, "OPW-SYM-KEY");
      raw.fill(0);
      await api.finalizeDevice(w.deviceId, wrapped);
      await putDevice({ id: recordId(w.serverUrl, w.session.user.id), deviceId: w.deviceId, key });
      answer = null;
      await done(w.serverUrl, w.email, { ...w.session, keyset: me.keyset }, api, keys);
      return { kind: "unlocked" };
    } catch (e) {
      // whatever arrived didn't come from someone who knows the code: don't use it, and drop the request
      await api.removeDevice(w.deviceId).catch(() => {});
      return cancelled(w, e instanceof LinkCodeMismatchError ? t("{reason} Sign in again to start over.", { reason: e.message }) : t("The approval couldn't be verified. Sign in again to start over."));
    }
  }
  if (!link?.a) return { kind: "waiting", failures: link?.failures ?? 0 };
  if (link.b || answered) return { kind: "verifying" };
  return { kind: "code", round: link.round, failures: link.failures, maxFailures: link.maxFailures, approver: link.approver };
}

export async function ssoLinkSubmit(code: string): Promise<object> {
  if (!isValidLinkCode(code)) throw new ExtError(t("Enter the 6-character code shown on your other device."));
  const w = await get<Waiting>(WAITING);
  if (!w) throw new ExtError(t("This request is no longer valid. Sign in again."));
  const api = newApi(w.serverUrl, w.session.token);
  const link = (await api.deviceKey(w.deviceId)).link;
  if (!link?.a) throw new ExtError(t("The approving device hasn't started yet."));
  const { message, state } = await linkDeviceRespond({ userId: w.session.user.id, deviceId: w.deviceId }, code, link.a);
  answer = { deviceId: w.deviceId, round: link.round, state };
  try {
    await api.linkReply(w.deviceId, link.round, message);
  } catch (e) {
    answer = null;
    throw friendly(e);
  }
  void follow(w.deviceId, link.round);
  return {};
}

/** Keeps going if the popup closes, so the approval finishes; storage reads keep the service worker awake. */
async function follow(deviceId: string, round: number) {
  const until = Date.now() + FLOW_TTL;
  while (Date.now() < until && answer?.deviceId === deviceId && answer.round === round) {
    await sleep(1000);
    if ((await get<Waiting>(WAITING))?.deviceId !== deviceId) return;
    const v = await ssoLinkPoll().catch(() => null);
    if (v && v.kind !== "verifying") return;
  }
}

/** Gives up on a sign-in in progress (Cancel, or starting over). */
export async function ssoCancel(): Promise<object> {
  await session.remove(PENDING);
  const w = await get<Waiting>(WAITING);
  S.ssoError = null;
  if (!w) return {};
  await session.remove(WAITING);
  answer = null;
  const api = newApi(w.serverUrl, w.session.token);
  await api.removeDevice(w.deviceId).catch(() => {});
  await deleteDevice(recordId(w.serverUrl, w.session.user.id));
  S.ssoWaiting = false;
  await api.signout().catch(() => {});
  return {};
}

// ───────────────────────────── approving another device ─────────────────────────────

let approving: { deviceId: string; round: number; state: LinkApproverState } | null = null;

/** which account a pending device belongs to (from the last list) */
const deviceAccounts = new Map<string, string>();
const ssoAccounts = () => accounts.filter((a) => a.ring && a.api && a.config.sso && a.config.userId);

/** The unlocked single sign-on account the device wants to join. */
async function trusted(deviceId: string): Promise<{ acc: Account; api: ApiClient; userId: string }> {
  const known = () => ssoAccounts().find((a) => a.id === deviceAccounts.get(deviceId));
  if (!known()) await pendingDevices(); // the list came from a background that has since stopped
  const acc = known();
  if (!acc) throw new ExtError(t("Unlock OpenPassword to approve devices."), "locked");
  return { acc, api: acc.api!, userId: acc.config.userId! };
}

/** New devices of mine waiting for approval. */
export async function pendingDevices(): Promise<{ devices: PendingSignIn[] }> {
  const lists = await Promise.all(
    ssoAccounts().map(async (acc) => {
      const pending = (await acc.api!.devices().catch(() => [])).filter((d) => d.state === "pending");
      for (const d of pending) deviceAccounts.set(d.id, acc.id);
      return pending;
    }),
  );
  return { devices: lists.flat().map((d) => ({ id: d.id, name: d.name, ip: d.ip ?? null, createdAt: d.createdAt })) };
}

/** The account key, opened with this browser's device key only when it's about to be sent to another device. */
async function accountSecret({ acc, api, userId }: { acc: Account; api: ApiClient; userId: string }) {
  const rec = await getDevice(recordId(acc.config.serverUrl, userId));
  const r = rec?.deviceId && rec.key ? await api.deviceKey(rec.deviceId) : null;
  if (!r?.encSymKey || !rec?.key) throw new ExtError(t("This browser isn't a trusted device. Approve from another one."));
  const me = await api.me();
  return { symKey: await decryptBytes(rec.key, r.encSymKey, "OPW-SYM-KEY"), publicKey: me.keyset.publicKey };
}

export async function approveStart(deviceId: string): Promise<{ code: string }> {
  const { api, userId } = await trusted(deviceId);
  const s = await linkApproverStart({ userId, deviceId });
  const r = await api.linkStart(deviceId, s.message).catch((e) => {
    throw friendly(e);
  });
  approving = { deviceId, round: r.round, state: s.state };
  return { code: s.code };
}

export async function approveCheck(): Promise<ApprovalCheck> {
  const a = approving;
  if (!a) return { result: "expired", failures: 0, maxFailures: 3 };
  const by = await trusted(a.deviceId);
  const { api } = by;
  let r;
  try {
    r = await api.linkStatus(a.deviceId);
  } catch (e) {
    if (e instanceof ApiError && e.status === 404) return { result: "cancelled", failures: 0, maxFailures: 3 };
    throw friendly(e);
  }
  const base = { failures: r.failures, maxFailures: r.maxFailures };
  if (approving !== a || r.round !== a.round || r.expiresAt < Date.now()) return { result: "expired", ...base };
  if (!r.b) return { result: "waiting", ...base };
  approving = null; // one attempt per round, however often the page polls
  try {
    const final = await linkApproverFinish(a.state, r.b, await accountSecret(by));
    await api.linkConfirm(a.deviceId, a.round, final);
    return { result: "approved", ...base };
  } catch (e) {
    if (!(e instanceof LinkCodeMismatchError || e instanceof LinkProtocolError)) throw friendly(e);
    const after = await api.linkFail(a.deviceId, a.round).catch(() => null);
    return after ? { result: "mismatch", failures: after.failures, maxFailures: after.maxFailures } : { result: "cancelled", failures: 3, maxFailures: 3 };
  }
}

/** The dialog closed: end the round so another device can approve. */
export async function approveStop(): Promise<object> {
  const a = approving;
  approving = null;
  const api = a && accountById(deviceAccounts.get(a.deviceId))?.api;
  if (api) await api.linkAbandon(a.deviceId).catch(() => {});
  return {};
}

export async function denyDevice(deviceId: string): Promise<object> {
  const { api } = await trusted(deviceId);
  await approveStop();
  await api.removeDevice(deviceId).catch((e) => {
    throw friendly(e);
  });
  return {};
}
