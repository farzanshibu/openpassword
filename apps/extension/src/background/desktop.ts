/**
 * Unlocking with the OpenPassword desktop app (Touch ID, or a question there) over native messaging. The protocol is in
 * shared/desktopbridge.ts, the app's side and the threat model in apps/desktop (README → "Unlocking browsers").
 *
 * This browser is connected to the app once: a code shown here and in the app proves that nobody sits in between, and
 * the app then knows this browser's key, which can't leave it (a non-extractable CryptoKey in IndexedDB). For an
 * unlock the app sends the account key, encrypted to a key made for that one request. It opens the vaults as the
 * password would and isn't kept.
 *
 * The connection stays open while the account is unlocked this way. When the app locks, signs out or quits, or the
 * connection ends for any other reason, the account locks here too.
 */
import { t } from "@openpassword/core/i18n/index";
import { resumeRequest, newBrowserKey, startPairing, unlockRequest, HOST_NAME, type BridgeRefusal, type BridgeReply } from "../shared/desktopbridge.ts";
import { ExtError, type DesktopPairView } from "../shared/messages.ts";
import { S, accounts, desktopSupported, onLock, type Account } from "./session.ts";

// ───────────── this browser's key ─────────────

interface Record_ {
  id: "browser";
  key: CryptoKeyPair;
  /** what the app calls this browser */
  browser: string;
}
const STORE = "keys";
function db<T>(mode: IDBTransactionMode, op: (s: IDBObjectStore) => IDBRequest<T>): Promise<T> {
  return new Promise((resolve, reject) => {
    const open = indexedDB.open("openpassword-desktop", 1);
    open.onupgradeneeded = () => open.result.createObjectStore(STORE, { keyPath: "id" });
    open.onerror = () => reject(open.error);
    open.onsuccess = () => {
      const d = open.result;
      const tx = d.transaction(STORE, mode);
      const req = op(tx.objectStore(STORE));
      tx.oncomplete = () => (d.close(), resolve(req.result));
      tx.onabort = tx.onerror = () => (d.close(), reject(tx.error));
    };
  });
}
const getKey = () => db<Record_ | undefined>("readonly", (s) => s.get("browser") as IDBRequest<Record_ | undefined>);

// ───────────── the connection ─────────────

const refusals: Record<BridgeRefusal, () => string> = {
  disabled: () => t("Unlocking browsers is turned off in the desktop app. Turn it on in its Desktop Settings."),
  locked: () => t("The desktop app is locked. Unlock it (or turn on Touch ID there), then try again."),
  account: () => t("The desktop app is signed in to a different account or server."),
  unidentified: () => t("The desktop app couldn't tell which program is asking, so it refused."),
  changed: () => t("The desktop app says this isn't the browser you connected. Connect it again in Settings."),
  unknown: () => t("The desktop app doesn't know this browser any more. Connect it again in Settings."),
  busy: () => t("The desktop app is already asking you something. Answer that first."),
  throttled: () => t("You denied the last request. Wait a little, then try again."),
  denied: () => t("The desktop app didn't approve it."),
  unsupported: () => t("The desktop app can't unlock this account in the browser. Accounts with single sign-on aren't supported, and your server may need an update."),
  invalid: () => t("The desktop app didn't understand this extension. Update both to the same version."),
  revoked: () => t("The desktop app has locked."),
};
const refused = (code: BridgeRefusal) => new ExtError((refusals[code] ?? refusals.invalid)(), `desktop_${code}`);

/** why the browser couldn't start the app's relay, or it ended at once */
function unavailable(): ExtError {
  const why = chrome.runtime.lastError?.message ?? "";
  if (/not found|no such native/i.test(why)) return new ExtError(t("This browser can't find the desktop app. In the app, open Desktop Settings → Browsers and turn on “Unlock browsers with OpenPassword”."), "desktop_missing");
  if (/forbidden|not allowed|permission/i.test(why)) return new ExtError(t("The desktop app doesn't allow this extension yet. Add its ID in Desktop Settings → Browsers: {id}", { id: chrome.runtime.id }), "desktop_forbidden");
  return new ExtError(t("The desktop app isn't running, or it isn't set up to unlock browsers."), "desktop_closed");
}

class Connection {
  private port: chrome.runtime.Port;
  private inbox: BridgeReply[] = [];
  private waiting: { resolve: (r: BridgeReply) => void; reject: (e: Error) => void } | null = null;
  private ended: ExtError | null = null;
  /** the session is over: the app said so, or the connection is gone */
  onEnd: (() => void) | null = null;

  constructor() {
    if (!chrome.runtime.connectNative) throw new ExtError(t("Allow OpenPassword to talk to the desktop app first."), "desktop_permission");
    this.port = chrome.runtime.connectNative(HOST_NAME);
    this.port.onMessage.addListener((m: BridgeReply) => {
      if (m?.op === "lock") return this.close();
      if (this.waiting) {
        this.waiting.resolve(m);
        this.waiting = null;
      } else if (this.inbox.length < 4) this.inbox.push(m);
    });
    this.port.onDisconnect.addListener(() => this.end(unavailable()));
  }
  send = (m: object) => this.port.postMessage({ v: 1, ...m });

  next(): Promise<BridgeReply> {
    const m = this.inbox.shift();
    if (m) return Promise.resolve(m);
    if (this.ended) return Promise.reject(this.ended);
    return new Promise((resolve, reject) => (this.waiting = { resolve, reject }));
  }

  /** the next message, which has to be this one */
  async expect<K extends BridgeReply["op"]>(op: K): Promise<Extract<BridgeReply, { op: K }>> {
    const m = await this.next();
    if (m.op === "refused") throw refused(m.code);
    if (m.op !== op) throw refused("invalid");
    return m as Extract<BridgeReply, { op: K }>;
  }

  private end(why: ExtError) {
    if (this.ended) return;
    this.ended = why;
    this.waiting?.reject(why);
    this.waiting = null;
    this.onEnd?.();
  }
  close() {
    this.port.disconnect();
    this.end(refused("revoked"));
  }
}

/** the connection each account's session hangs on */
const sessions = new Map<string, Connection>();

function hold(acc: Account, c: Connection) {
  sessions.get(acc.id)?.close();
  sessions.set(acc.id, c);
  c.onEnd = () => {
    if (sessions.get(acc.id) !== c) return;
    sessions.delete(acc.id);
    if (acc.ring && acc.sess?.grant) void acc.lock(t("OpenPassword locked together with the desktop app."));
  };
}
// locked here first: the app needn't keep the session
onLock((acc) => {
  const c = sessions.get(acc.id);
  sessions.delete(acc.id);
  c?.close();
});

// ───────────── connecting this browser ─────────────

let view: DesktopPairView = { step: "connecting" };
let pairing: Connection | null = null;
/** the window opened for it: a website could open the same page, and must not get the app to ask */
let windowId: number | null = null;

/** Opens the window that shows the code (the popup would close as soon as the app asks). */
export async function desktopConnect(): Promise<object> {
  if (!desktopSupported()) throw new ExtError(t("The desktop app can't unlock browsers on this computer."));
  pairing?.close();
  view = { step: "connecting" };
  windowId = null;
  const w = await chrome.windows.create({ url: chrome.runtime.getURL("frame.html?desktop=1"), type: "popup", width: 420, height: 400, focused: true });
  windowId = w?.id ?? null;
  return {};
}

/** The window asks how it's going; `start`: begin (again). */
export async function desktopPair(sender: chrome.runtime.MessageSender, start: boolean): Promise<DesktopPairView> {
  // (the window can ask before the browser told us its id)
  for (let i = 0; i < 20 && windowId === null; i++) await new Promise((r) => setTimeout(r, 50));
  if (sender.frameId || windowId === null || sender.tab?.windowId !== windowId) return { step: "failed", message: t("This request has expired.") };
  if (start) {
    pairing?.close();
    view = { step: "connecting" };
    void pair();
  }
  return view;
}

async function pair() {
  let c: Connection | null = null;
  // the person reads two screens: keep the service worker awake meanwhile
  const awake = setInterval(() => void chrome.storage.session.get("desktop"), 20_000);
  try {
    c = pairing = new Connection();
    const { challenge } = await c.expect("hello");
    const key = await newBrowserKey();
    const p = await startPairing(key);
    c.send({ op: "pair", commit: p.commit });
    const { nonce } = await c.expect("nonce");
    if (pairing !== c) return;
    view = { step: "code", code: await p.code(challenge, nonce) };
    c.send({ op: "reveal", ...p.reveal });
    const { browser } = await c.expect("paired");
    if (pairing !== c) return;
    await db("readwrite", (s) => s.put({ id: "browser", key, browser } satisfies Record_));
    await chrome.storage.local.set({ desktop: { at: Date.now() } });
    S.desktop = true;
    // unlocking after a browser restart needs the server sessions kept, sealed with each account's key
    await Promise.all(accounts.map((a) => a.seal().catch(() => {})));
    view = { step: "done" };
  } catch (e) {
    if (pairing === c) view = { step: "failed", message: e instanceof Error ? e.message : String(e) };
  } finally {
    clearInterval(awake);
    if (pairing === c) pairing = null;
    c?.close();
  }
}

/** Forgets the app: its key, and what was kept for it. Accounts it unlocked lock. */
export async function desktopDisconnect() {
  S.desktop = false;
  await chrome.storage.local.remove("desktop");
  await db("readwrite", (s) => s.clear());
  for (const c of [...sessions.values()]) c.close();
  await Promise.all(accounts.map((a) => a.unseal()));
  await chrome.permissions?.remove({ permissions: ["nativeMessaging"] }).catch(() => {});
}

// ───────────── unlocking ─────────────

const asking = new Set<string>();

export async function desktopUnlock(acc: Account): Promise<{ mfa: false; offline: boolean }> {
  const { serverUrl, userId, sso } = acc.config;
  const mine = S.desktop ? await getKey() : undefined;
  if (!mine) throw new ExtError(t("Connect this browser to the desktop app in Settings first."), "desktop_unknown");
  if (sso || !userId || acc.phase() === "setup") throw refused("unsupported");
  if (acc.ring) return { mfa: false, offline: acc.offline };
  if (asking.has(acc.id)) throw refused("busy");
  asking.add(acc.id);
  let c: Connection | null = null;
  const awake = setInterval(() => void chrome.storage.session.get("desktop"), 20_000);
  try {
    c = new Connection();
    const { challenge } = await c.expect("hello");
    const r = await unlockRequest(mine.key, challenge, mine.browser, serverUrl, userId);
    c.send(r.request);
    const answer = await c.expect("key");
    const key = await r.open(answer).catch(() => {
      throw refused("invalid");
    });
    hold(acc, c);
    try {
      const done = await acc.unlockWithAccountKey(key, answer.grant);
      // the app locked while this was going on
      if (sessions.get(acc.id) !== c) {
        await acc.lock(t("OpenPassword locked together with the desktop app."));
        throw refused("revoked");
      }
      return done;
    } finally {
      key.fill(0);
    }
  } catch (e) {
    if (c && sessions.get(acc.id) === c && !acc.ring) sessions.delete(acc.id);
    if (!acc.ring) c?.close();
    throw e;
  } finally {
    clearInterval(awake);
    asking.delete(acc.id);
  }
}

/** The background was restarted: accounts the app unlocked only stay so if the app says the session still stands. */
export async function resumeDesktop() {
  await Promise.all(
    accounts.map(async (acc) => {
      const grant = acc.ring && acc.sess?.grant;
      if (!grant) return;
      try {
        const mine = await getKey();
        if (!mine) throw refused("unknown");
        const c = new Connection();
        hold(acc, c);
        const { challenge } = await c.expect("hello");
        c.send(await resumeRequest(mine.key, challenge, mine.browser, grant));
        await c.expect("ok");
      } catch {
        if (acc.ring && acc.sess?.grant === grant) await acc.lock(t("OpenPassword locked together with the desktop app."));
      }
    }),
  );
}
