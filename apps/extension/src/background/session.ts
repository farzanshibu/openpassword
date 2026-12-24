/**
 * Account state for the extension: sign in (SRP + two-factor), unlock, lock, auto-lock, delta sync and the
 * offline copy — for each signed-in account.
 *
 * Several accounts can be signed in, on the same or different servers. Each is an `Account`: its own keys, API client,
 * session, items, permissions, policies, offline copy, usage reports and private preferences, stored under its own
 * names (`acct:<id>:…`, see shared/accounts.ts), and it locks, syncs, goes offline or signs out by itself. Only the
 * settings and a sign-in in progress are shared (`S`). Code that acts on an item gets it together with its account
 * (`findItem`, `heldItems`) and uses that account for everything it does with it.
 *
 * MV3 service workers are stopped when idle, so each session lives in chrome.storage.session (memory only,
 * trusted extension contexts only):
 *  - unlocked: the session token and the unwrapped vault keys (raw, base64), so a restarted worker resumes
 *    without the account password;
 *  - locked: only the token and the still-encrypted keyset (+ KDF salt). Unlocking re-derives the keys from
 *    the password and Secret Key on this device and reuses the server session, so there's no new sign-in,
 *    no two-factor prompt and no "new sign-in" email each time. A full sign-in (SRP + two-factor) happens
 *    when there's no session: first use, after a browser restart, or when the server ended the session.
 * The account private key is never stored, so a vault we have no key for (shared after a worker restart)
 * asks for an unlock.
 *
 * Single sign-on accounts have no password or Secret Key (sso.ts): locking forgets the keys, and unlocking goes
 * through the identity provider again, then opens the account key with this browser's device key. They have no
 * offline copy.
 *
 * Unlocking with the desktop app (desktop.ts) brings the account key instead of the password. That can't start a
 * server session, so while a browser is connected to the app the session token is also kept in storage.local, sealed
 * with the account key ("sealed"): without it every browser restart would need the password once.
 *
 * Offline copy: chrome.storage.local "acct:<id>:offline" holds an OfflineCopy (@openpassword/core) of the account —
 * ciphertext only (the encrypted keyset, wrapped vault keys and encrypted items, exactly as the server
 * stores them), so it survives browser restarts and lock. It is rewritten after syncs that change something
 * and deleted on sign-out and when the server rejects the session (401).
 * When the server can't be reached (network error, timeout, or 502/503/504 from a reverse proxy), unlocking
 * opens the copy instead: the password is checked by decrypting the keyset, and the vault is read-only
 * ("offline") until a sync succeeds again. With a server session that is just the next delta sync (from the
 * copy's serverTime); without one (the browser was restarted while offline) the person has to unlock again,
 * because a full sign-in needs the password and maybe a two-factor code.
 */
import {
  ApiClient,
  ApiError,
  CredentialsChangedError,
  KeyRing,
  MfaRequiredError,
  OFFLINE_COPY_VERSION,
  OfflinePasswordError,
  ServerProofError,
  SsoRequiredError,
  applySync,
  decryptJSON,
  deriveKeys,
  encryptItem,
  encryptJSON,
  exportAesKey,
  formatSecretKey,
  fromB64,
  importAesKey,
  isValidSecretKey,
  itemFileIds,
  itemState,
  isTemplate,
  login,
  mergeSyncRecords,
  missingPermission,
  newId,
  permissionsForSave,
  syncChangesRecords,
  toB64,
  unlockKeyset,
  unlockKeysetWithSymKey,
  unlockOfflineCopy,
  vaultCan,
  type AccountInfo,
  type EncBlob,
  type Item,
  type ItemRecord,
  type ItemUsageAction,
  type ItemUsageField,
  type ItemUsageReport,
  type Keyset,
  type LoginResult,
  type OfflineCopy,
  type OfflineRecords,
  type Policies,
  type SyncResponse,
  type SyncState,
  type UnlockedKeyset,
  type UserInfo,
  type Vault,
  type VaultRecord,
  type SessionInfo,
} from "@openpassword/core";
import { deleteDevice, recordId, wipeDevices } from "./devicekeys.ts";
import { OLD_LOCAL, OLD_SESSION, accountKey, lockAfter, migrate, pickHolder, readRegistry, saveOrder, shortestLock, type Registry } from "../shared/accounts.ts";
import { DEFAULT_SERVER_URL, DEFAULT_SETTINGS, ExtError, type AccountSummary, type Phase, type PublicState, type Settings } from "../shared/messages.ts";
import { canEditIn, goneVaultIds, prefsVaultOf, revokedForgets, saveVaultOf } from "../shared/vaultrules.ts";
import { msg, t } from "@openpassword/core/i18n/index";
import { initI18n } from "../shared/i18n.ts";

interface Config {
  serverUrl: string;
  email: string | null;
  secretKey: string | null;
  /** single sign-on account: no password or Secret Key (see sso.ts) */
  sso?: boolean;
  userId: string | null;
  userName: string | null;
  accountName: string | null;
  /**
   * The server's credentialStamp from the last sign-in (SessionInfo.credentialStamp): sent with the next full sign-in
   * so the server can say when the Secret Key was replaced elsewhere (missing in configs from older builds).
   */
  stamp?: string | null;
}

/** account details kept in the offline copy */
interface Profile {
  user: UserInfo;
  account: AccountInfo;
  policies: Policies | null;
}

/** chrome.storage.session "acct:<id>:sess" */
interface StoredSession {
  /** null: unlocked from the offline copy with no server session (kept only while unlocked) */
  token: string | null;
  serverUrl: string;
  userId: string;
  policyAutoLock: number | null;
  /** encrypted keyset + KDF parameters, for unlocking without a new sign-in */
  keyset: Keyset | null;
  kdf: { salt: string; iterations: number } | null;
  /** present only while unlocked */
  vaultKeys: Record<string, string> | null;
  /** for the offline copy (missing in sessions from older builds: fetched from /api/me when needed) */
  profile?: Profile | null;
  /** unlocked, but the server couldn't be reached: read-only */
  offline?: boolean;
  /** unlocked with the desktop app: locked again when the app locks (desktop.ts) */
  grant?: string | null;
}

class NeedsUnlockError extends Error {}

/** KeyRing that can also run from cached vault keys alone (after a service worker restart). */
class ExtKeyRing extends KeyRing {
  canUnwrap: boolean;
  constructor(keys: UnlockedKeyset | null) {
    super(keys as UnlockedKeyset);
    this.canUnwrap = !!keys;
  }
  override async vaultKey(rec: Pick<VaultRecord, "id" | "encVaultKey" | "via">): Promise<CryptoKey> {
    const hit = this.vaultKeys.get(rec.id);
    if (hit) return hit;
    if (!this.canUnwrap) throw new NeedsUnlockError();
    return super.vaultKey(rec);
  }
}

/** usage ranking and "never save" sites (per kind of item): kept on disk only encrypted, readable only while unlocked */
interface PrivatePrefs {
  lastUsed: Record<string, number>;
  /** sites where logins are never offered for saving */
  neverSave: string[];
  neverSaveCards?: string[];
  neverSaveIdentities?: string[];
  /** sites where "Sign in with …" isn't offered for saving */
  neverSaveSocial?: string[];
  neverSaveApiKeys?: string[];
  /** hashes of API keys the person chose not to save */
  dismissedKeys?: string[];
  /** ids of the items opened last in the popup, newest first */
  recent?: string[];
}

export type SaveKind = "login" | "card" | "identity" | "social" | "apiKey";
const NEVER_KEY = { login: "neverSave", card: "neverSaveCards", identity: "neverSaveIdentities", social: "neverSaveSocial", apiKey: "neverSaveApiKeys" } as const;
const PREFS_AAD = "opw-extension-prefs";
const SEAL_AAD = "opw-extension-session";

/** `stamp`: the stored credentialStamp, sent when signing in with the stored Secret Key (never with one just typed) */
type Creds = { serverUrl: string; email: string; secretKey: string; stamp?: string | null };

/** What the accounts share. */
export const S = {
  settings: { ...DEFAULT_SETTINGS } as Settings,
  /** a sign-in waiting for its second factor; `accountId`: the account being unlocked (null: a new one) */
  pendingMfa: null as { err: MfaRequiredError; api: ApiClient; creds: Creds; accountId: string | null; duo?: { waiting: boolean; error: string | null } } | null,
  /** why a sign-in that isn't an account yet was given up (Duo) */
  signInError: null as string | null,
  /** a single sign-on is waiting for this browser to be approved */
  ssoWaiting: false,
  ssoError: null as string | null,
  /** this browser is connected to the desktop app (desktop.ts) */
  desktop: false,
};

/** the signed-in accounts, in the order they were added */
export const accounts: Account[] = [];
let active: string | null = null;
/** the server last signed in to, for the sign-in form */
let signInServer = DEFAULT_SERVER_URL;

const local = chrome.storage.local;
const session = chrome.storage.session;
const REGISTRY = "accounts";
const saveRegistry = () => local.set({ [REGISTRY]: { v: 1, ids: accounts.map((a) => a.id), active } satisfies Registry, signInServer });

/** Encrypted item/vault records as last synced, so a woken service worker only needs a delta sync. */
interface RecordCache {
  syncAt: number;
  vaults: VaultRecord[];
  items: ItemRecord[];
  travelMode?: boolean;
  lastSyncedAt?: number | null;
  /** the offline copy holds these same records */
  copySaved?: boolean;
}

/** fetch() itself failed: no network, DNS, connection refused or reset */
class NetworkError extends Error {
  /** the server that didn't answer */
  server: string;
  constructor(message: string, server: string) {
    super(message);
    this.server = server;
  }
}

/** the response headers must arrive within HEADERS_TIMEOUT_MS (so an unreachable server is noticed soon), the whole response within API_TIMEOUT_MS */
const HEADERS_TIMEOUT_MS = 15_000;
const API_TIMEOUT_MS = 30_000;
export const timedFetch: typeof fetch = async (input, init) => {
  const ctl = new AbortController();
  const timeout = (ms: number) => setTimeout(() => ctl.abort(new DOMException("The server didn't respond in time.", "TimeoutError")), ms);
  const total = timeout(API_TIMEOUT_MS);
  const headers = timeout(HEADERS_TIMEOUT_MS);
  try {
    return await fetch(input, { ...init, signal: ctl.signal });
  } catch (e) {
    clearTimeout(total);
    if (e instanceof DOMException) throw e;
    throw new NetworkError(e instanceof Error ? e.message : String(e), typeof input === "string" && URL.canParse(input) ? new URL(input).origin : "");
  } finally {
    clearTimeout(headers);
  }
};
export const newApi = (baseUrl: string, token: string | null = null) => new ApiClient({ baseUrl, token, fetch: timedFetch });

/** The server can't be reached: network failure, timeout, or a reverse proxy whose backend is down. */
export function unreachable(e: unknown): boolean {
  if (e instanceof NetworkError) return true;
  if (e instanceof DOMException && (e.name === "TimeoutError" || e.name === "AbortError")) return true;
  if (e instanceof TypeError && /fetch|network/i.test(e.message)) return true; // a response body cut off mid-way
  return e instanceof ApiError && (e.status === 502 || e.status === 503 || e.status === 504);
}

const OFFLINE_MESSAGE = msg("You're offline: OpenPassword can't reach your server, so it can't save changes. Nothing was saved. Try again when you're back online.");
const RECONNECT_MESSAGE = msg("OpenPassword can reach your server again, but you need to unlock it again to reconnect. Nothing was saved. Open OpenPassword, choose Unlock to reconnect, then try again.");

const copyAsSync = (copy: OfflineCopy): SyncResponse => ({
  serverTime: copy.serverTime,
  vaults: copy.vaults,
  items: copy.items,
  travelMode: copy.travelMode,
  recoveryPublicKey: null,
});

const USAGE_BATCH = 200;
const USAGE_MAX = 1000;

export class Account {
  /** this account's id on this device (random; also in its storage names) */
  readonly id: string;
  config: Config = { serverUrl: DEFAULT_SERVER_URL, email: null, secretKey: null, userId: null, userName: null, accountName: null, stamp: null };
  api: ApiClient | null = null;
  ring: ExtKeyRing | null = null;
  /** the server session, kept while locked */
  sess: StoredSession | null = null;
  items: Record<string, Item> = {};
  vaults: Vault[] = [];
  /** encrypted records behind `items`/`vaults` (cached in storage.session) */
  private records: Record<string, ItemRecord> = {};
  private vaultRecords: VaultRecord[] = [];
  private syncAt = 0;
  travelMode = false;
  lastSyncedAt: number | null = null;
  /** unlocked from (or kept on) the offline copy because the server can't be reached: read-only */
  offline = false;
  /** offline without a server session, and the server answers again: unlocking again reconnects */
  reconnect = false;
  /** the offline copy in storage.local holds exactly `records` (false: missing, older or unknown) */
  private copySaved = false;
  syncError: string | null = null;
  lockReason: string | null = null;
  policyAutoLock: number | null = null;
  /** in-memory mirror of prefs().lastUsed while unlocked */
  lastUsed: Record<string, number> = {};

  /** bumped by deleteCopy(), so a write that was already under way never brings a deleted copy back */
  private copyGen = 0;
  private prefsLoaded: Promise<PrivatePrefs> | null = null;
  /** loads items after a worker restart: from the record cache plus a delta sync (lazily, when first needed) */
  private firstSync: Promise<void> | null = null;
  private syncing: { ring: ExtKeyRing; p: Promise<SyncResult> } | null = null;
  /** when sync() or probe() last asked the server */
  private lastTry = 0;
  private probing: Promise<SyncResult> | null = null;
  private usageQueue: ItemUsageReport[] = [];
  private usageTimer: ReturnType<typeof setTimeout> | null = null;
  /** signed out: nothing is written for it any more */
  private gone = false;

  constructor(id: string) {
    this.id = id;
  }

  key = (name: string) => accountKey(this.id, name);

  phase = (): Phase => (this.ring ? "unlocked" : this.config.email && (this.config.secretKey || this.config.sso) ? "locked" : "setup");

  /** what to call it: the account's name, with the email when another one has the same name */
  get label(): string {
    const name = this.config.accountName || this.config.userName || this.config.email || "OpenPassword";
    return this.config.email && accounts.some((a) => a !== this && a.config.accountName === this.config.accountName) ? `${name} (${this.config.email})` : name;
  }

  get origin(): string | null {
    try {
      return new URL(this.config.serverUrl).origin;
    } catch {
      return null;
    }
  }

  offlineError = () => new ExtError(t(this.reconnect ? RECONNECT_MESSAGE : OFFLINE_MESSAGE), "offline");

  // ───────────── persistence ─────────────

  private async saveConfig() {
    if (!this.gone) await local.set({ [this.key("config")]: this.config });
  }

  /** startup: the stored details, and the session if the browser wasn't restarted */
  async restore(config: Config, sess: StoredSession | undefined) {
    this.config = { ...this.config, ...config };
    // a session without a token only exists while unlocked from the offline copy
    const usable = sess && (sess.token || sess.vaultKeys);
    if (usable && this.config.email && sess.serverUrl === this.config.serverUrl && sess.userId === this.config.userId) {
      this.sess = sess;
      this.policyAutoLock = sess.policyAutoLock;
      if (sess.vaultKeys) await this.resume(sess.vaultKeys);
    } else if (sess) await session.remove(this.key("sess"));
  }

  async persistSession() {
    const sess = this.sess;
    const ring = this.ring;
    if (!sess) return;
    let vaultKeys: Record<string, string> | null = null;
    if (ring) {
      vaultKeys = {};
      for (const [id, key] of ring.vaultKeys) vaultKeys[id] = toB64(await exportAesKey(key));
    }
    // locked or signed out while exporting: never write keys back
    if (this.sess !== sess || this.ring !== ring) return;
    sess.vaultKeys = vaultKeys;
    sess.policyAutoLock = this.policyAutoLock;
    sess.offline = !!ring && this.offline;
    await session.set({ [this.key("sess")]: sess });
  }

  async persistCache(ring: ExtKeyRing) {
    if (this.ring !== ring) return;
    const cache: RecordCache = {
      syncAt: this.syncAt,
      vaults: this.vaultRecords,
      items: Object.values(this.records),
      travelMode: this.travelMode,
      lastSyncedAt: this.lastSyncedAt,
      copySaved: this.copySaved,
    };
    // storage.session has a quota (10 MB): very large vaults just do full syncs
    await session.set({ [this.key("cache")]: cache }).catch(() => session.remove(this.key("cache")));
  }

  heldRecords = (): OfflineRecords => ({ serverTime: this.syncAt, vaults: this.vaultRecords, items: Object.values(this.records), travelMode: this.travelMode });

  /** The offline copy for the configured account, or null. */
  async loadCopy(): Promise<OfflineCopy | null> {
    const c = await read<OfflineCopy>(local, this.key("offline"));
    const { userId, email } = this.config;
    if (!c || c.version !== OFFLINE_COPY_VERSION || !userId || c.userId !== userId || c.email !== email) return null;
    if (!c.keyset || !c.kdf || !Array.isArray(c.vaults) || !Array.isArray(c.items)) return null;
    return c;
  }

  async deleteCopy() {
    this.copyGen++;
    this.copySaved = false;
    await local.remove([this.key("offline"), this.key("offlineSyncedAt")]);
  }

  /** Writes what `this.records` holds as the offline copy. On a storage error (quota) the copy is dropped and the extension carries on without it. */
  async saveCopy(ring: ExtKeyRing) {
    let profile = this.sess?.profile;
    if (!profile && this.api && this.ring === ring) {
      // a session from an older build: fetch the account details once
      profile = await this.api
        .me()
        .then((me) => ({ user: me.user, account: me.account, policies: me.policies }))
        .catch(() => null);
      if (profile && this.sess && this.ring === ring) this.sess.profile = profile;
    }
    const sess = this.sess;
    const { userId, email } = this.config;
    // nothing changes between these checks and local.set() below (no await), so a lock or sign-out can't slip in between
    if (this.ring !== ring || !sess?.keyset || !sess.kdf || !profile || !userId || !email || sess.userId !== userId) return;
    const copy: OfflineCopy = {
      version: OFFLINE_COPY_VERSION,
      userId,
      email,
      kdf: sess.kdf,
      keyset: sess.keyset,
      user: profile.user,
      account: profile.account,
      policies: profile.policies,
      savedAt: Date.now(),
      ...this.heldRecords(),
    };
    const gen = this.copyGen;
    try {
      await local.set({ [this.key("offline")]: copy, [this.key("offlineSyncedAt")]: this.lastSyncedAt ?? copy.savedAt });
      if (gen === this.copyGen && this.ring === ring) this.copySaved = true;
    } catch (e) {
      console.warn("OpenPassword: couldn't save the offline copy; carrying on without it", e);
      this.copySaved = false;
      if (gen === this.copyGen) await local.remove([this.key("offline"), this.key("offlineSyncedAt")]).catch(() => {});
    }
  }

  /** Puts the records of an offline copy (already decrypted into `state`) in memory. */
  async useCopy(ring: ExtKeyRing, copy: OfflineCopy, state: SyncState) {
    if (this.ring !== ring) return;
    const syncedAt = await read<number>(local, this.key("offlineSyncedAt"));
    if (this.ring !== ring) return;
    this.items = state.items;
    this.vaults = state.vaults;
    this.records = Object.fromEntries(copy.items.map((i) => [i.id, i]));
    this.vaultRecords = copy.vaults;
    this.syncAt = copy.serverTime;
    this.travelMode = copy.travelMode;
    this.lastSyncedAt = typeof syncedAt === "number" ? syncedAt : copy.savedAt;
    this.copySaved = true;
    this.itemsThere?.();
    if (this.sess && !this.sess.profile) this.sess.profile = { user: copy.user, account: copy.account, policies: copy.policies };
    await this.persistCache(ring);
    for (const fn of syncListeners) await fn(this);
  }

  prefs(): Promise<PrivatePrefs> {
    const ring = this.ring;
    if (!ring) return Promise.resolve({ lastUsed: {}, neverSave: [] });
    this.prefsLoaded ??= (async () => {
      const empty: PrivatePrefs = { lastUsed: {}, neverSave: [] };
      const blob = await read<{ vaultId: string; enc: EncBlob }>(local, this.key("prefs"));
      const key = blob && ring?.vaultKeys.get(blob.vaultId);
      if (!blob || !key) return empty;
      try {
        return { ...empty, ...(await decryptJSON<PrivatePrefs>(key, blob.enc, PREFS_AAD)) };
      } catch {
        return empty;
      }
    })().then((p) => {
      if (this.ring === ring) this.lastUsed = p.lastUsed;
      return p;
    });
    return this.prefsLoaded;
  }

  /** The vault whose key encrypts the private preferences (Personal, else the first: guests have none). */
  prefsVault = (): Vault | null => prefsVaultOf(this.vaults);

  async savePrefs(p: PrivatePrefs) {
    const vault = this.prefsVault();
    const key = vault && this.ring?.vaultKeys.get(vault.id);
    if (!vault || !key) return;
    await local.set({ [this.key("prefs")]: { vaultId: vault.id, enc: await encryptJSON(key, p, PREFS_AAD) } });
  }

  async markUsed(itemId: string) {
    const p = await this.prefs();
    p.lastUsed = Object.fromEntries(Object.entries({ ...p.lastUsed, [itemId]: Date.now() }).sort((a, b) => b[1] - a[1]).slice(0, 500));
    this.lastUsed = p.lastUsed;
    await this.savePrefs(p);
  }

  /** Items opened last in the popup (ids), after adding `opened`. */
  async recentItems(opened?: string): Promise<string[]> {
    const p = await this.prefs();
    if (opened && this.items[opened]) {
      p.recent = [opened, ...(p.recent ?? []).filter((id) => id !== opened)].slice(0, 20);
      await this.savePrefs(p);
    }
    return (p.recent ?? []).filter((id) => !!this.items[id]);
  }

  async neverSaveHosts(kind: SaveKind = "login"): Promise<string[]> {
    return (await this.prefs())[NEVER_KEY[kind]] ?? [];
  }

  async addNeverSave(host: string, kind: SaveKind = "login") {
    const p = await this.prefs();
    const list = p[NEVER_KEY[kind]] ?? [];
    if (!list.includes(host)) p[NEVER_KEY[kind]] = [...list, host];
    await this.savePrefs(p);
  }

  /** Effective auto-lock minutes: the setting, capped by this account's policy. 0 = never. */
  autoLockMinutes = (): number => lockAfter(S.settings.autoLockMinutes, this.policyAutoLock);

  async resume(vaultKeys: Record<string, string>) {
    const sess = this.sess!;
    const ring = new ExtKeyRing(null);
    for (const [id, raw] of Object.entries(vaultKeys)) ring.vaultKeys.set(id, await importAesKey(fromB64(raw), true));
    this.api = sess.token ? newApi(sess.serverUrl, sess.token) : null;
    this.ring = ring;
    this.offline = !!sess.offline || !sess.token;
    this.firstSync = null; // items are loaded when something needs them (alarms that only check idle state don't)
  }

  async restoreItems() {
    const ring = this.ring;
    if (!ring) return;
    const cache = await read<RecordCache>(session, this.key("cache"));
    if (cache && cache.vaults.every((v) => ring.vaultKeys.has(v.id))) {
      const r: SyncResponse = { serverTime: cache.syncAt, vaults: cache.vaults, items: cache.items, travelMode: !!cache.travelMode, recoveryPublicKey: null };
      const res = await applySync(ring, r, {}, true);
      if (this.ring !== ring) return;
      this.items = res.items;
      this.vaults = res.vaults;
      this.records = Object.fromEntries(cache.items.map((i) => [i.id, i]));
      this.vaultRecords = cache.vaults;
      this.syncAt = cache.syncAt;
      this.travelMode = !!cache.travelMode;
      this.lastSyncedAt = cache.lastSyncedAt ?? null;
      this.copySaved = !!cache.copySaved;
      this.itemsThere?.();
      await this.sync(false);
      return;
    }
    // no record cache (too large for storage.session): the offline copy has the same records
    const copy = await this.loadCopy();
    if (copy && copy.vaults.every((v) => ring.vaultKeys.has(v.id))) {
      const state = await applySync(ring, copyAsSync(copy), {}, true);
      await this.useCopy(ring, copy, state);
      if (this.ring !== ring) return;
      await this.sync(false);
    } else await this.sync(true);
  }

  /** the items of a resumed session are there (from the record cache or the offline copy); the delta sync may still run */
  private itemsThere: (() => void) | null = null;

  /** Resolves once this account's items are loaded. With other accounts unlocked, a slow server only gets a moment. */
  loaded(): Promise<void> {
    if (!this.ring) return Promise.resolve();
    const there = new Promise<void>((r) => (this.itemsThere = r));
    this.firstSync ??= this.restoreItems();
    if (accounts.filter((a) => a.ring).length < 2) return this.firstSync;
    return Promise.race([this.firstSync, there.then(() => new Promise<void>((r) => setTimeout(r, 1500)))]);
  }

  async unlock(password: string): Promise<{ mfa: boolean; offline?: boolean }> {
    const { serverUrl, email, secretKey } = this.config;
    if (!email || !secretKey) throw new ExtError(t("Sign in first."));
    if (!password) throw new ExtError(t("Enter your account password."));
    const sess = this.sess;
    if (sess?.token && sess.keyset && sess.kdf) {
      // unlock on this device with the existing session
      let keys: UnlockedKeyset | null = null;
      try {
        const { encKey } = await deriveKeys(password, secretKey, email, sess.kdf.salt, sess.kdf.iterations);
        keys = await unlockKeyset(encKey, sess.keyset);
      } catch {
        keys = null; // wrong password, or it was changed on another device: let the server decide
      }
      if (keys) {
        const r = await this.openSession(keys, null);
        if (r) return r;
        // the server ended the session and this device's details are out of date (new Secret Key, device removed):
        // it forgot them, so the person signs in again with the new ones
        if (!this.config.secretKey) throw new ExtError(this.lockReason ?? t("Sign in again."), "credentials_changed");
        // the server ended the session meanwhile: sign in again
      }
    }
    return signInFully({ serverUrl, email, secretKey, stamp: this.config.stamp ?? null }, password, this);
  }

  /** Unlocks with the account's keys and the server session this device holds. Null: the server ended that session. */
  private async openSession(keys: UnlockedKeyset, grant: string | null): Promise<{ mfa: false; offline: boolean } | null> {
    const sess = this.sess!;
    const ring = new ExtKeyRing(keys);
    this.api = newApi(sess.serverUrl, sess.token);
    this.ring = ring;
    this.offline = false;
    this.reconnect = false;
    this.lockReason = null;
    sess.grant = grant;
    const r = await this.sync(true);
    if (r === "offline" && this.ring === ring) {
      // the server can't be reached: show the offline copy (read-only) and keep the session for later
      const copy = await this.loadCopy();
      if (!copy) {
        await this.lock();
        throw noCopyError(new NetworkError("unreachable", this.config.serverUrl));
      }
      await this.useCopy(ring, copy, await applySync(ring, copyAsSync(copy), {}, true));
    }
    this.firstSync = Promise.resolve();
    if (this.ring !== ring) return null;
    await this.persistSession();
    await this.seal();
    applyIdleSettings();
    for (const fn of unlockListeners) fn(this);
    return { mfa: false, offline: this.offline };
  }

  /**
   * The server can't be reached and there's no usable session: unlock the offline copy. The password (and
   * Secret Key) are checked by decrypting the keyset; a wrong one throws "Incorrect password."
   */
  async unlockFromCopy(secretKey: string, password: string, cause: unknown): Promise<{ mfa: false; offline: true }> {
    const copy = await this.loadCopy();
    if (!copy) throw noCopyError(cause);
    const opened = await unlockOfflineCopy(copy, password, secretKey).catch((e) => {
      throw friendly(e, this.config.serverUrl);
    });
    const ring = new ExtKeyRing(opened.keys);
    for (const [id, k] of opened.ring.vaultKeys) ring.vaultKeys.set(id, k);
    for (const [id, k] of opened.ring.groupPrivateKeys) ring.groupPrivateKeys.set(id, k);
    return this.openCopy(copy, ring, opened.state, null);
  }

  private async openCopy(copy: OfflineCopy, ring: ExtKeyRing, state: SyncState, grant: string | null): Promise<{ mfa: false; offline: true }> {
    const { serverUrl } = this.config;
    const profile: Profile = { user: copy.user, account: copy.account, policies: copy.policies };
    // a server session we couldn't reach is kept for reconnecting; otherwise this one has no token
    const kept = this.sess?.token && this.sess.serverUrl === serverUrl && this.sess.userId === copy.userId ? this.sess : null;
    this.sess = kept ?? {
      token: null,
      serverUrl,
      userId: copy.userId,
      policyAutoLock: copy.policies?.autoLockMinutes || null,
      keyset: copy.keyset,
      kdf: copy.kdf,
      vaultKeys: null,
      profile,
      offline: true,
    };
    this.sess.profile ??= profile;
    this.sess.grant = grant;
    this.api = kept?.token ? newApi(kept.serverUrl, kept.token) : null;
    this.ring = ring;
    this.offline = true;
    this.reconnect = false;
    this.lockReason = null;
    this.syncError = null;
    this.policyAutoLock = this.sess.policyAutoLock ?? (copy.policies?.autoLockMinutes || null);
    applyIdleSettings();
    await this.useCopy(ring, copy, state);
    this.firstSync = Promise.resolve();
    await this.persistSession();
    for (const fn of unlockListeners) fn(this);
    return { mfa: false, offline: true };
  }

  /**
   * The desktop app released the account key (desktop.ts): unlock with the server session this device holds — in
   * memory, or sealed with that key — else, with none, read-only from the offline copy.
   */
  async unlockWithAccountKey(raw: Uint8Array<ArrayBuffer>, grant: string): Promise<{ mfa: false; offline: boolean }> {
    const copy = await this.loadCopy();
    const open = (keyset: Keyset) =>
      unlockKeysetWithSymKey(raw, keyset).catch(() => {
        throw new ExtError(t("The desktop app's key doesn't open this account. Unlock with your account password."), "desktop");
      });
    if (!this.sess?.token) {
      const key = await importAesKey(raw);
      const blob = await read<EncBlob>(local, this.key("sealed"));
      const held = blob ? await decryptJSON<{ token: string; userId: string }>(key, blob, SEAL_AAD).catch(() => null) : null;
      if (held && held.userId === this.config.userId) {
        const { serverUrl } = this.config;
        const me = copy ? null : await newApi(serverUrl, held.token).me().catch((e) => {
          throw friendly(e, serverUrl);
        });
        const from = copy ?? me!;
        this.sess = {
          token: held.token,
          serverUrl,
          userId: held.userId,
          policyAutoLock: from.policies?.autoLockMinutes || null,
          keyset: from.keyset,
          kdf: copy?.kdf ?? null,
          vaultKeys: null,
          profile: { user: from.user, account: from.account, policies: from.policies ?? null },
        };
        this.policyAutoLock = this.sess.policyAutoLock;
      }
    }
    if (this.sess?.token && this.sess.keyset) {
      const r = await this.openSession(await open(this.sess.keyset), grant);
      if (r) return r;
      throw new ExtError(this.lockReason ?? t("Your session ended. Unlock OpenPassword to sign in again."), "session_ended");
    }
    if (!copy) throw new ExtError(t("This browser has no session with your server any more. Unlock with your account password this time."), "session_ended");
    const ring = new ExtKeyRing(await open(copy.keyset));
    const r = await this.openCopy(copy, ring, await applySync(ring, copyAsSync(copy), {}, true), grant);
    void this.sync(false); // the server may well be there: say that unlocking with the password reconnects
    return r;
  }

  /** While connected to the desktop app: keep the session token for the next browser start, sealed with the account key. */
  async seal() {
    const { sess, ring } = this;
    if (!S.desktop || this.config.sso || !sess?.token || !ring?.canUnwrap) return;
    const blob = await encryptJSON(ring.keys.symKey, { token: sess.token, userId: sess.userId }, SEAL_AAD);
    if (this.sess === sess && S.desktop) await local.set({ [this.key("sealed")]: blob });
  }
  unseal = () => local.remove(this.key("sealed"));

  /** A finished sign-in: this account now has these details, session and keys. */
  async adopt(api: ApiClient, r: Pick<LoginResult, "session" | "keys"> & { kdf: LoginResult["kdf"] | null }, creds: Omit<Creds, "secretKey"> & { secretKey: string | null }) {
    const was = this.config;
    if (was.email !== null && (was.email !== creds.email || was.serverUrl !== creds.serverUrl || (was.userId !== null && was.userId !== r.session.user.id))) {
      await this.deleteCopy();
      await local.remove(this.key("prefs"));
      await session.remove(this.key("pkIndex"));
    }
    this.clearUnlocked();
    this.config = {
      serverUrl: creds.serverUrl,
      email: creds.email,
      secretKey: creds.secretKey,
      sso: creds.secretKey === null,
      userId: r.session.user.id,
      userName: r.session.user.name,
      accountName: r.session.account.name,
      stamp: r.session.credentialStamp ?? null,
    };
    await this.saveConfig();
    const profile: Profile = { user: r.session.user, account: r.session.account, policies: null };
    this.sess = { token: r.session.token, serverUrl: creds.serverUrl, userId: r.session.user.id, policyAutoLock: null, keyset: r.session.keyset, kdf: r.kdf, vaultKeys: null, profile };
    const ring = new ExtKeyRing(r.keys);
    this.api = api;
    this.ring = ring;
    this.lockReason = null;
    try {
      const me = await api.me();
      profile.policies = me.policies ?? null;
      this.policyAutoLock = me.policies?.autoLockMinutes || null;
    } catch {
      this.policyAutoLock = null;
    }
    applyIdleSettings();
    const res = await this.sync(true);
    if (res === "offline" && this.ring === ring) {
      // signed in, then the server went away: the offline copy (if this account has one) beats an empty vault
      const copy = await this.loadCopy();
      if (copy) await this.useCopy(ring, copy, await applySync(ring, copyAsSync(copy), {}, true));
    }
    this.firstSync = Promise.resolve();
    await this.persistSession();
    await this.seal();
    for (const fn of unlockListeners) fn(this);
  }

  /** Locked single sign-on account: has the server ended the kept session (device removed: delete the device key)? */
  async checkLockedSession() {
    const sess = this.sess;
    if (!this.config.sso || this.ring || !sess?.token) return;
    try {
      await newApi(sess.serverUrl, sess.token).me();
    } catch (e) {
      if (e instanceof ApiError && e.status === 401 && this.sess === sess && !this.ring) await this.sessionEnded(e);
    }
  }

  clearUnlocked() {
    this.api = null;
    this.ring = null;
    this.items = {};
    this.vaults = [];
    this.records = {};
    this.vaultRecords = [];
    this.lastUsed = {};
    this.prefsLoaded = null;
    this.firstSync = null;
    this.syncAt = 0;
    this.travelMode = false;
    this.syncError = null;
    if (S.pendingMfa?.accountId === this.id) S.pendingMfa = null;
    this.offline = false;
    this.reconnect = false;
    this.copySaved = false;
  }

  /**
   * Locks: vault keys and items are forgotten; the server session stays for the next unlock, and so does the
   * offline copy (it is encrypted). A session without a token (offline copy only) is dropped.
   */
  async lock(reason: string | null = null) {
    void this.flushUsage(); // the server session stays, so reports already queued still go
    this.clearUnlocked();
    this.lockReason = reason;
    await session.remove(this.key("cache"));
    if (this.sess?.token) {
      this.sess.vaultKeys = null;
      this.sess.offline = false;
      this.sess.grant = null;
      await session.set({ [this.key("sess")]: this.sess });
    } else {
      this.sess = null;
      await session.remove(this.key("sess"));
    }
    await locked(this);
  }

  /** Offline without a server session and the server is back: lock, so unlocking signs in again. */
  lockToReconnect = () => this.lock(t("Unlock OpenPassword to reconnect to your server."));

  /** Ends the server session too (sign out, or the server rejected the token). */
  private async dropSession() {
    const token = this.sess?.token;
    const serverUrl = this.sess?.serverUrl;
    this.sess = null;
    this.usageQueue.length = 0;
    this.clearUnlocked();
    await session.remove([this.key("sess"), this.key("pkIndex"), this.key("cache")]);
    await this.unseal();
    await locked(this);
    if (token && serverUrl) await newApi(serverUrl, token).signout().catch(() => {});
  }

  /**
   * This device's sign-in details are out of date (the Secret Key was replaced on another device, or the account was
   * recovered with a recovery code) or the device was removed from the account: delete what it keeps for the account —
   * the offline copy, the session, the encrypted preferences and the Secret Key — and ask for a new sign-in with the
   * new details (the server address and email stay filled in).
   */
  async forgetAccountData(message: string) {
    await this.deleteCopy();
    await this.dropSession();
    await local.remove(this.key("prefs"));
    await this.forgetDeviceKey();
    this.config = { ...this.config, secretKey: null, sso: false, stamp: null };
    await this.saveConfig();
    this.lockReason = message;
  }

  private async forgetDeviceKey() {
    const { serverUrl, userId } = this.config;
    if (userId) await deleteDevice(recordId(serverUrl, userId)).catch((e) => console.error("OpenPassword: couldn't delete the device key", e));
  }

  /**
   * The server rejected the session (401). A session it ended on purpose comes as `session_revoked` with the reason
   * (signed out elsewhere, password or Secret Key changed, device removed…) and `wipe` when the device should delete
   * what it keeps for the account.
   */
  private async sessionEnded(e: ApiError) {
    const revoked = e.code === "session_revoked";
    if (revokedForgets(e)) {
      await this.forgetAccountData(e.message || t("Sign in to OpenPassword again."));
      return;
    }
    await this.deleteCopy();
    await this.dropSession();
    this.lockReason = revoked && e.message ? e.message : t("Your session ended. Unlock OpenPassword to sign in again.");
  }

  /** Signs out and deletes everything this browser keeps for the account. */
  async signOut() {
    if (S.pendingMfa?.accountId === this.id) S.pendingMfa = null;
    this.gone = true;
    const i = accounts.indexOf(this);
    if (i >= 0) accounts.splice(i, 1);
    if (active === this.id) active = null;
    if (!accounts.length) signInServer = this.config.serverUrl;
    await this.deleteCopy();
    await this.dropSession();
    await this.forgetDeviceKey();
    await local.remove(["config", "offline", "offlineSyncedAt", "prefs", "sealed"].map((n) => this.key(n)));
    await saveRegistry();
    if (S.settings.defaultAccount === this.id) await saveSettings({ defaultAccount: "" });
    if (!accounts.length) await wipeDevices();
  }

  /** The server stopped answering: keep what we have, read-only. */
  async goOffline(ring: ExtKeyRing) {
    if (this.ring !== ring || this.offline) return;
    this.offline = true;
    await this.persistSession();
  }

  sync(full = false): Promise<SyncResult> {
    const ring = this.ring;
    if (!ring) return Promise.resolve("skipped");
    if (!this.api) return this.probe();
    if (this.syncing?.ring === ring) return this.syncing.p;
    const api = this.api;
    this.lastTry = Date.now();
    const p = (async (): Promise<SyncResult> => {
      try {
        const r = await api.sync(full ? undefined : this.syncAt || undefined);
        if (this.ring !== ring) return "skipped"; // locked meanwhile
        if (!ring.canUnwrap && r.vaults.some((v) => !ring.vaultKeys.has(v.id))) {
          await this.lock(t("You were given access to a new vault. Unlock OpenPassword to open it."));
          return "skipped";
        }
        const keyIds = () => [...ring.vaultKeys.keys()].sort().join();
        const before = keyIds();
        // vaults I had that the server no longer sends: hidden by Travel Mode, or access removed
        const gone = goneVaultIds([...this.vaults.map((v) => v.id), ...ring.vaultKeys.keys()], r.vaults);
        const travelOn = r.travelMode && !this.travelMode;
        // the private preferences may be encrypted with a vault that's going away: read them while its key is here
        if (gone.length) await this.prefs();
        if (this.ring !== ring) return "skipped";
        const res = await applySync(ring, r, this.items, full);
        if (this.ring !== ring) return "skipped";
        const prev = this.heldRecords();
        const next = mergeSyncRecords(prev, r, full);
        const changed = syncChangesRecords(prev, r, full);
        const wasOffline = this.offline;
        this.items = res.items;
        this.vaults = res.vaults;
        this.records = Object.fromEntries(next.items.map((i) => [i.id, i]));
        this.vaultRecords = next.vaults;
        this.syncAt = next.serverTime;
        this.travelMode = next.travelMode;
        this.lastSyncedAt = Date.now();
        this.syncError = null;
        this.offline = false;
        this.reconnect = false;
        // storage.session keeps unwrapped vault keys: rewrite them whenever the set changed (a hidden vault's key goes)
        if (keyIds() !== before || full || wasOffline) await this.persistSession();
        // the offline copy (storage.local) and the record cache (storage.session) hold exactly what the server sent
        if (changed || !this.copySaved || gone.length) await this.saveCopy(ring);
        else if (this.ring === ring) await local.set({ [this.key("offlineSyncedAt")]: this.lastSyncedAt }).catch(() => {}); // the copy is still current
        await this.persistCache(ring);
        if ((gone.length || travelOn) && this.ring === ring) await this.vaultsGone(ring, gone);
        for (const fn of syncListeners) await fn(this);
        if (this.usageQueue.length) void this.flushUsage();
        return "ok";
      } catch (e) {
        if (e instanceof ApiError && e.status === 401) {
          if (this.sess?.token !== api.token) return "skipped"; // a newer session replaced this one meanwhile
          await this.sessionEnded(e);
          return "ended";
        }
        if (this.ring !== ring) return "skipped";
        if (unreachable(e)) {
          await this.goOffline(ring);
          return "offline";
        }
        this.syncError = friendly(e, this.config.serverUrl).message;
        return "error";
      }
    })().finally(() => {
      if (this.syncing?.p === p) this.syncing = null;
    });
    this.syncing = { ring, p };
    return p;
  }

  /**
   * Vaults are gone after a sync (Travel Mode hid them, or access was removed). Their keys, records and items are
   * already out of memory, storage.session (keys, record cache) and the offline copy; this also drops usage reports
   * not sent yet, rewrites the private preferences without the gone items (with a key that's still here), and lets
   * the rest of the extension forget logos, prompts and frames that named them.
   */
  async vaultsGone(ring: ExtKeyRing, vaultIds: string[]) {
    const ids = new Set(vaultIds);
    for (let i = this.usageQueue.length - 1; i >= 0; i--) if (ids.has(this.usageQueue[i].vaultId)) this.usageQueue.splice(i, 1);
    if (this.prefsLoaded) {
      const p = await this.prefsLoaded;
      if (this.ring !== ring) return;
      p.lastUsed = Object.fromEntries(Object.entries(p.lastUsed).filter(([id]) => !!this.items[id]));
      this.lastUsed = p.lastUsed;
      p.recent = p.recent?.filter((id) => !!this.items[id]);
      if (this.prefsVault()) await this.savePrefs(p).catch(() => {});
      else await local.remove(this.key("prefs"));
    }
    for (const fn of vaultsGoneListeners) await fn(this, vaultIds);
  }

  /** Offline without a server session: checks whether the server answers again (then unlocking again reconnects). */
  probe(): Promise<SyncResult> {
    const ring = this.ring;
    if (!ring || !this.offline) return Promise.resolve("skipped");
    this.probing ??= (async (): Promise<SyncResult> => {
      this.lastTry = Date.now();
      let up = false;
      try {
        const res = await timedFetch(`${this.config.serverUrl}/api/health`, { cache: "no-store", credentials: "omit" });
        up = !(res.status >= 502 && res.status <= 504);
      } catch {
        up = false;
      }
      if (this.ring === ring) this.reconnect = up;
      return up ? "reconnect" : "offline";
    })().finally(() => {
      this.probing = null;
    });
    return this.probing;
  }

  /** Offline: try to reconnect (called every minute), unless something asked the server just now. */
  async retryOffline() {
    await this.loaded();
    if (this.offline && this.ring && Date.now() - this.lastTry > 30_000) await this.sync(false);
  }

  /** Before a change: offline, try to reconnect once; still offline, refuse clearly (nothing is queued). */
  async ensureOnline() {
    if (!this.offline) return;
    await this.sync(false);
    if (this.offline && this.ring) throw this.offlineError();
  }

  vaultOf = (id: string): Vault | undefined => this.vaults.find((v) => v.id === id);

  /** Where new items go in this account: the default vault from Settings, else the first with Create items (Personal first), or null (see saveVaultOf). */
  saveVault = (): Vault | null => saveVaultOf(this.vaults, S.settings.defaultVaultId);

  /** Saving changes to this item needs Edit items in its vault. */
  canEdit = (item: Pick<Item, "vaultId">): boolean => canEditIn(this.vaults, item);

  /** Revealing and copying passwords and other concealed fields (filling them is always allowed). */
  canViewPasswords = (vaultId: string): boolean => vaultCan(this.vaultOf(vaultId), "view_and_copy_passwords");

  /** Queues a usage report (sent within seconds, in batches). Nothing is reported when the account turned it off. */
  reportUsage(itemId: string, action: ItemUsageAction, field?: ItemUsageField) {
    const item = this.items[itemId];
    if (!item || !this.ring || !this.sess?.token) return;
    if (this.sess.profile?.policies?.itemUsageReporting === false) return;
    this.usageQueue.push({ itemId, vaultId: item.vaultId, action, ...(field ? { field } : {}) });
    if (this.usageQueue.length > USAGE_MAX) this.usageQueue.splice(0, this.usageQueue.length - USAGE_MAX);
    this.usageTimer ??= setTimeout(() => {
      this.usageTimer = null;
      void this.flushUsage();
    }, 2000);
  }

  /** Sends queued usage reports. Offline they wait (bounded) for the next successful sync. */
  async flushUsage() {
    const sess = this.sess;
    if (!sess?.token || this.offline) return;
    const api = newApi(sess.serverUrl, sess.token);
    while (this.usageQueue.length && this.sess === sess) {
      const batch = this.usageQueue.splice(0, USAGE_BATCH);
      try {
        await api.reportItemUsage(batch);
      } catch (e) {
        if (unreachable(e)) this.usageQueue.unshift(...batch); // try again after the next sync
        return; // anything else (an ended session, an older server without the endpoint): dropped
      }
    }
  }

  async putItem(item: Item): Promise<Item> {
    await this.ensureOnline();
    const api = this.api;
    const ring = this.ring;
    const key = ring?.vaultKeys.get(item.vaultId);
    if (!api || !ring || !key) throw new ExtError(t("OpenPassword is locked."), "locked");
    const { enc, state, trashedAt } = await encryptItem(key, item);
    let rec: ItemRecord;
    try {
      // fileIds: the attachments the item uses, so the server deletes them with it
      rec = await api.putItem(item.id, { vaultId: item.vaultId, enc, state, trashedAt, baseVersion: item.version, fileIds: itemFileIds(item) });
    } catch (e) {
      if (e instanceof ApiError && e.status === 401 && this.sess?.token === api.token) {
        await this.sessionEnded(e);
        throw new ExtError(t("{reason} Nothing was saved.", { reason: this.lockReason ?? t("Your session ended. Unlock OpenPassword to sign in again.") }), this.config.secretKey || this.config.sso ? "locked" : "credentials_changed");
      }
      if (unreachable(e)) {
        await this.goOffline(ring);
        throw this.offlineError();
      }
      throw e;
    }
    const saved = { ...item, version: rec.version };
    // locked while saving: the server has it, but nothing decrypted goes back into memory
    if (this.ring !== ring) return saved;
    this.items[item.id] = saved;
    this.records[item.id] = rec;
    // the next sync brings it too, but the offline copy should have it right away
    this.copySaved = false;
    void this.saveCopy(ring).then(() => this.persistCache(ring));
    return saved;
  }

  /** Creates a new item (version 0). Needs Create items in its vault. */
  async createItem(item: Item): Promise<Item> {
    const miss = missingPermission(this.vaults, permissionsForSave(null, { vaultId: item.vaultId, state: itemState(item) }));
    if (miss) throw forbidden(miss.vaultName, miss.label);
    try {
      return await this.putItem({ ...item, version: 0 });
    } catch (e) {
      throw friendly(e, this.config.serverUrl);
    }
  }

  /** Updates an item; on a version conflict (409) re-syncs and applies the change to the latest copy. */
  async updateItem(id: string, mutate: (current: Item) => Item): Promise<Item> {
    for (let attempt = 0; ; attempt++) {
      const cur = this.items[id];
      if (!cur) throw new ExtError(t("That item no longer exists."));
      const next = mutate(structuredClone(cur));
      // Edit items (and Archive / Delete items, or moving, when the change needs them)
      const miss = missingPermission(this.vaults, permissionsForSave({ vaultId: cur.vaultId, state: itemState(cur) }, { vaultId: next.vaultId, state: itemState(next) }));
      if (miss) throw forbidden(miss.vaultName, miss.label);
      try {
        return await this.putItem(next);
      } catch (e) {
        if (e instanceof ApiError && e.status === 409 && attempt < 2) {
          await this.sync(false);
          continue;
        }
        throw friendly(e, this.config.serverUrl);
      }
    }
  }
}

// ───────────────────────────── which account ─────────────────────────────

export const accountById = (id: string | null | undefined): Account | null => accounts.find((a) => a.id === id) ?? null;

/** Unlocked accounts, the one new items go to first. */
export const unlockedAccounts = (): Account[] => saveOrder(accounts, S.settings.defaultAccount).filter((a) => a.ring);

/** What pages and the popup work with: unlocked when any account is. */
export const phase = (): Phase => (accounts.some((a) => a.ring) ? "unlocked" : accounts.some((a) => a.phase() === "locked") ? "locked" : "setup");

/** an item and the account it's in */
export interface Held {
  acc: Account;
  item: Item;
}

const HOLDER = {
  server: (a: Held) => a.acc.config.serverUrl,
  rights: (a: Held) => {
    const v = a.acc.vaultOf(a.item.vaultId);
    return (vaultCan(v, "edit_items") ? 2 : 0) + (vaultCan(v, "view_and_copy_passwords") ? 1 : 0);
  },
};

/** The item with this id: in that account, or without one, in the unlocked account that `heldItems` lists it for. */
export function findItem(itemId: string, accountId?: string | null): Held | null {
  if (accountId) {
    const acc = accountById(accountId);
    const item = acc?.ring ? acc.items[itemId] : undefined;
    return acc && item ? { acc, item } : null;
  }
  return pickHolder(
    unlockedAccounts().flatMap((acc) => (Object.hasOwn(acc.items, itemId) ? [{ acc, item: acc.items[itemId] }] : [])),
    HOLDER,
  );
}

/** Every item of the unlocked accounts but templates, which are never matched, filled or saved into. */
export const heldItems = (): Held[] => heldWithTemplates().filter((h) => !isTemplate(h.item));

/** Every item of the unlocked accounts; one that two accounts share is listed once. */
export function heldWithTemplates(): Held[] {
  const open = unlockedAccounts();
  if (open.length === 1) return Object.values(open[0].items).map((item) => ({ acc: open[0], item }));
  const byId = new Map<string, Held[]>();
  for (const acc of open) for (const item of Object.values(acc.items)) byId.set(item.id, [...(byId.get(item.id) ?? []), { acc, item }]);
  return [...byId.values()].map((h) => pickHolder(h, HOLDER)!);
}

/** The account a vault belongs to (the same order as for items). */
export const accountOfVault = (vaultId: string, accountId?: string | null): Account | null =>
  accountId ? (accountById(accountId)?.ring ? accountById(accountId) : null) : (unlockedAccounts().find((a) => a.vaultOf(vaultId)) ?? null);

/** when each item was last used, over all unlocked accounts */
export const lastUsedAll = (): Record<string, number> => Object.assign({}, ...unlockedAccounts().map((a) => a.lastUsed));

/**
 * Where a new item goes: the account chosen for saving, and in it the first vault with Create items. If that account is
 * locked or has no such vault, the next unlocked one (prompts name the account when there are several). Null: nowhere.
 */
export function saveTarget(accountId?: string | null): { acc: Account; vault: Vault } | null {
  for (const acc of accountId ? [accountById(accountId)] : unlockedAccounts()) {
    const vault = acc?.ring ? acc.saveVault() : null;
    if (acc && vault) return { acc, vault };
  }
  return null;
}

/** pages of any account's own server */
export const isServerOrigin = (origin: string): boolean => !!origin && accounts.some((a) => a.origin === origin);

/** The account the popup is about: the one asked for, else the last one shown, unlocked ones first. */
export function currentAccount(accountId?: string | null): Account | null {
  if (accountId) return accountById(accountId);
  const pick = (list: Account[]) => list.find((a) => a.id === active) ?? list[0] ?? null;
  return pick(unlockedAccounts()) ?? pick(saveOrder(accounts, S.settings.defaultAccount).filter((a) => a.phase() === "locked")) ?? pick(accounts);
}

export async function selectAccount(accountId: string) {
  if (!accountById(accountId)) throw new ExtError(t("That account is no longer signed in."));
  active = accountId;
  await saveRegistry();
}

const summary = (a: Account): AccountSummary => ({
  id: a.id,
  phase: a.phase(),
  serverUrl: a.config.serverUrl,
  email: a.config.email,
  userName: a.config.userName,
  accountName: a.config.accountName,
  sso: !!a.config.sso,
  offline: a.offline && !!a.ring,
  reconnect: a.reconnect && !!a.ring,
  lastSyncedAt: a.lastSyncedAt,
  syncError: a.syncError,
  lockReason: a.lockReason,
  policyAutoLockMinutes: a.policyAutoLock,
  isDefault: saveOrder(accounts, S.settings.defaultAccount)[0] === a,
});

export function publicState(accountId?: string | null): PublicState {
  const a = currentAccount(accountId);
  const m = S.pendingMfa;
  return {
    phase: a?.phase() ?? "setup",
    accountId: a?.id ?? null,
    accounts: accounts.map(summary),
    serverUrl: a?.config.serverUrl ?? signInServer,
    email: a?.config.email ?? null,
    userName: a?.config.userName ?? null,
    accountName: a?.config.accountName ?? null,
    mfaPending: !!m,
    mfa: m ? { totp: m.err.methods.totp || m.err.methods.securityKeys > 0, duo: !!m.err.methods.duo, duoWaiting: !!m.duo?.waiting, duoError: m.duo?.error ?? null } : null,
    sso: !!a?.config.sso,
    ssoWaiting: S.ssoWaiting,
    ssoError: S.ssoError,
    settings: S.settings,
    policyAutoLockMinutes: a?.policyAutoLock ?? null,
    lastSyncedAt: a?.lastSyncedAt ?? null,
    syncError: a?.syncError ?? null,
    lockReason: a?.lockReason ?? S.signInError,
    offline: !!a?.offline && !!a.ring,
    reconnect: !!a?.reconnect && !!a.ring,
    desktop: { supported: desktopSupported(), connected: S.desktop },
  };
}

/** native messaging, on systems where the desktop app offers it (it doesn't on Windows, see the desktop README) */
export const desktopSupported = () => __TARGET__ !== "safari" && !/Windows|Android|CrOS/.test(navigator.userAgent);

// ───────────────────────────── events ─────────────────────────────

/** `last`: no account is unlocked any more */
type LockFn = (acc: Account, last: boolean) => void | Promise<void>;
const lockListeners: LockFn[] = [];
export const onLock = (fn: LockFn) => lockListeners.push(fn);
/** One listener's failure must not keep the others from forgetting. */
async function locked(acc: Account) {
  const last = !accounts.some((a) => a.ring);
  await Promise.all(lockListeners.map(async (fn) => fn(acc, last)).map((p) => p.catch((e) => console.error("OpenPassword:", e))));
}
const unlockListeners: ((acc: Account) => void)[] = [];
export const onUnlock = (fn: (acc: Account) => void) => unlockListeners.push(fn);
/**
 * Vaults went away at a sync (Travel Mode hid them, or access was removed): their keys and items are already gone
 * from memory; listeners drop whatever else they keep about them (logos, prompts, frames).
 */
const vaultsGoneListeners: ((acc: Account, vaultIds: string[]) => void | Promise<void>)[] = [];
export const onVaultsGone = (fn: (acc: Account, vaultIds: string[]) => void | Promise<void>) => vaultsGoneListeners.push(fn);
const syncListeners: ((acc: Account) => void | Promise<void>)[] = [];
export const onSync = (fn: (acc: Account) => void | Promise<void>) => syncListeners.push(fn);

/** ok: synced; offline: the server can't be reached; ended: it rejected the session; reconnect: it answers again, but there's no session */
export type SyncResult = "ok" | "offline" | "ended" | "error" | "reconnect" | "skipped";

// ───────────────────────────── errors ─────────────────────────────

/** `server`: the address the failed request went to, when the error doesn't say */
export function friendly(e: unknown, server = ""): ExtError {
  if (e instanceof ExtError) return e;
  const url = e instanceof NetworkError && e.server ? e.server : server;
  if (e instanceof CredentialsChangedError) return new ExtError(e.message, e.kind === "password" ? "bad_password" : "credentials_changed");
  if (e instanceof SsoRequiredError) return new ExtError(t("This account signs in with single sign-on. Use Sign in with SSO."), "sso");
  if (e instanceof ServerProofError) return new ExtError(e.message, "server_proof");
  if (e instanceof OfflinePasswordError) return new ExtError(t("Incorrect password."), "bad_password");
  if (e instanceof ApiError && unreachable(e) && url) return new ExtError(t("Can't reach the server at {url} ({status} {error}). Try again later.", { url, status: e.status, error: e.message || t("error") }), "network");
  if (e instanceof ApiError) return new ExtError(e.message || t("Server error ({status})", { status: e.status }), e.code);
  if ((e instanceof NetworkError || e instanceof TypeError) && url) return new ExtError(t("Can't reach the server at {url}. Check the address and your connection.", { url }), "network");
  if (e instanceof DOMException && (e.name === "TimeoutError" || e.name === "AbortError")) return new ExtError(t("The server didn't respond in time. Try again."), "network");
  console.error("OpenPassword:", e);
  return new ExtError(e instanceof Error ? e.message : t("Something went wrong. Try again."));
}

const noCopyError = (cause: unknown) =>
  new ExtError(t("{reason} This browser has no offline copy of your vault yet, so OpenPassword can't unlock until it can reach the server.", { reason: friendly(cause).message }), "network");

export const forbidden = (vaultName: string, label: string) =>
  new ExtError(t("You don't have permission to do that in “{vault}” (it needs “{permission}”). Ask someone who manages the vault.", { vault: vaultName, permission: t(label) }), "forbidden");

// ───────────────────────────── settings, startup ─────────────────────────────

export async function saveSettings(patch: Partial<Settings>) {
  S.settings = { ...S.settings, ...patch };
  if (typeof S.settings.autoLockMinutes !== "number" || S.settings.autoLockMinutes < 0) S.settings.autoLockMinutes = DEFAULT_SETTINGS.autoLockMinutes;
  // a default vault is in one of the accounts: new items go to that one
  if (patch.defaultVaultId) S.settings.defaultAccount = accountOfVault(patch.defaultVaultId)?.id ?? S.settings.defaultAccount;
  if (!accountById(S.settings.defaultAccount)) S.settings.defaultAccount = "";
  await local.set({ settings: S.settings });
  if (patch.language) await initI18n(S.settings.language);
  applyIdleSettings();
}

/** The browser reports one idle time: the shortest any unlocked account locks after (index.ts checks each account's own). */
export function applyIdleSettings() {
  const m = shortestLock(unlockedAccounts().map((a) => a.autoLockMinutes()));
  // detection interval is in seconds (min 15); Safari has no idle API (index.ts locks on inactivity instead)
  chrome.idle?.setDetectionInterval(Math.max(15, Math.round((m ?? 60) * 60)));
}

async function init() {
  try {
    await session.setAccessLevel({ accessLevel: "TRUSTED_CONTEXTS" });
  } catch {
    /* older browsers: trusted-only is the default */
  }
  const got = await local.get(["settings", REGISTRY, "signInServer", "desktop", ...OLD_LOCAL]);
  if (got.settings) S.settings = { ...DEFAULT_SETTINGS, ...(got.settings as Settings) };
  if (typeof got.signInServer === "string") signInServer = got.signInServer;
  S.desktop = !!got.desktop;
  await initI18n(S.settings.language).catch(() => {});
  let registry = readRegistry(got[REGISTRY]);
  if (!registry) {
    // the first start after an update from a version with one account
    const m = migrate(got, await session.get([...OLD_SESSION]), newId());
    if (m) {
      if (m.signInServer) signInServer = m.signInServer;
      await session.set(m.session).catch(() => {});
      await local.set({ ...m.local, [REGISTRY]: m.registry, signInServer });
      registry = m.registry;
    }
  }
  if (registry && OLD_LOCAL.some((k) => got[k] !== undefined)) {
    await local.remove([...OLD_LOCAL]);
    await session.remove([...OLD_SESSION]);
  }
  await local.remove(["lastUsed", "neverSave", "pkIndex"]); // plaintext keys from earlier builds
  S.ssoWaiting = !!(await session.get("ssoLink")).ssoLink;
  active = registry?.active ?? null;
  for (const id of registry?.ids ?? []) {
    const acc = new Account(id);
    const config = await read<Config>(local, acc.key("config"));
    if (!config) continue;
    accounts.push(acc);
    // one account that can't be restored doesn't keep the others from starting
    await acc.restore(config, await read<StoredSession>(session, acc.key("sess"))).catch((e) => console.error("OpenPassword: couldn't resume an account", e));
  }
  applyIdleSettings();
}

async function read<T>(area: chrome.storage.StorageArea, key: string): Promise<T | undefined> {
  return ((await area.get(key)) as Record<string, T | undefined>)[key];
}

export const ready: Promise<void> = init().catch((e) => console.error("OpenPassword: init failed", e));

/** Resolves once the unlocked accounts' items are loaded (or after 10 s if a server is slow). */
export function synced(): Promise<void> {
  const open = accounts.filter((a) => a.ring);
  if (!open.length) return Promise.resolve();
  return Promise.race([Promise.allSettled(open.map((a) => a.loaded())).then(() => {}), new Promise<void>((r) => setTimeout(r, 10_000))]);
}

export const lockAll = (reason: string | null = null) => Promise.all(accounts.filter((a) => a.ring).map((a) => a.lock(reason)));

// ───────────────────────────── signing in ─────────────────────────────

export function deviceName(): string {
  const ua = navigator.userAgent;
  const browser = /Edg\//.test(ua)
    ? "Edge"
    : /Firefox\//.test(ua)
      ? "Firefox"
      : /Brave/.test(ua)
        ? "Brave"
        : /Chrome\//.test(ua)
          ? "Chrome"
          : /Safari\//.test(ua)
            ? "Safari"
            : "Browser";
  const os = /Mac OS X|Macintosh/.test(ua) ? "macOS" : /Windows/.test(ua) ? "Windows" : /CrOS/.test(ua) ? "ChromeOS" : /Linux/.test(ua) ? "Linux" : "Unknown OS";
  return `OpenPassword extension – ${browser} on ${os}`;
}

export function normalizeServerUrl(input: string): string {
  let s = input.trim() || DEFAULT_SERVER_URL;
  if (!/^https?:\/\//i.test(s)) s = (/^(localhost|127\.0\.0\.1)(:|$)/.test(s) ? "http://" : "https://") + s;
  let u: URL;
  try {
    u = new URL(s);
  } catch {
    throw new ExtError(t("Enter a valid server address, like https://vault.example.com"));
  }
  if (u.protocol !== "https:" && u.protocol !== "http:") throw new ExtError(t("The server address must start with https://"));
  return (u.origin + u.pathname).replace(/\/+$/, "");
}

/**
 * Full sign-in: SRP handshake, then two-factor if the account has it. `target`: the account being unlocked, whose
 * offline copy opens when the server can't be reached (null: a new sign-in).
 */
async function signInFully(creds: Creds, password: string, target: Account | null): Promise<{ mfa: boolean; offline?: boolean }> {
  const api = newApi(creds.serverUrl);
  S.signInError = null;
  try {
    const r = await login(api, { email: creds.email, secretKey: creds.secretKey, password, stamp: creds.stamp }, deviceName());
    await finishLogin(api, r, creds);
    return { mfa: false };
  } catch (e) {
    if (e instanceof MfaRequiredError) {
      S.pendingMfa = { err: e, api, creds, accountId: target?.id ?? null };
      return { mfa: true };
    }
    if (target && unreachable(e)) return target.unlockFromCopy(creds.secretKey, password, e);
    // the Secret Key was replaced on another device (or the account recovered): the stored one can't work any more
    if (target && e instanceof CredentialsChangedError && e.kind !== "password") await target.forgetAccountData(e.message);
    throw friendly(e, creds.serverUrl);
  }
}

/** Signs in to an account: a new one, or one this browser already has (its session is replaced once this one works). */
export async function signIn(input: { serverUrl: string; email: string; secretKey: string; password: string }) {
  const serverUrl = normalizeServerUrl(input.serverUrl);
  const email = input.email.trim().toLowerCase();
  if (!/^[^\s@]+@[^\s@]+$/.test(email)) throw new ExtError(t("Enter your email address."));
  if (!isValidSecretKey(input.secretKey)) throw new ExtError(t("That doesn't look like a valid Secret Key. It starts with K2- and has 7 groups."));
  if (!input.password) throw new ExtError(t("Enter your account password."));
  await clearSso();
  return signInFully({ serverUrl, email, secretKey: formatSecretKey(input.secretKey) }, input.password, null);
}

async function finishLogin(api: ApiClient, r: Pick<LoginResult, "session" | "keys"> & { kdf: LoginResult["kdf"] | null }, creds: Omit<Creds, "secretKey"> & { secretKey: string | null }) {
  const here = accounts.filter((a) => a.config.serverUrl === creds.serverUrl);
  let acc = here.find((a) => a.config.userId === r.session.user.id) ?? here.find((a) => a.config.email === creds.email) ?? null;
  const old = acc?.sess;
  if (!acc) accounts.push((acc = new Account(newId())));
  active = acc.id;
  S.signInError = null;
  await saveRegistry();
  await acc.adopt(api, r, creds);
  // the new session replaces the one kept while locked
  if (old?.token && old.token !== r.session.token) void newApi(old.serverUrl, old.token).signout().catch(() => {});
}

export async function completeMfa(code: string) {
  const p = S.pendingMfa;
  if (!p) throw new ExtError(t("This sign-in attempt expired. Start again."), "mfa_expired");
  const c = code.trim();
  const isTotp = /^\d[\d\s]{5,7}$/.test(c);
  try {
    const r = await p.err.complete(isTotp ? { code: c.replace(/\s/g, "") } : { recoveryCode: c });
    S.pendingMfa = null;
    await finishLogin(p.api, r, p.creds);
  } catch (e) {
    if (e instanceof ApiError && e.code === "mfa_expired") S.pendingMfa = null;
    throw friendly(e, p.creds.serverUrl);
  }
}

export function cancelMfa() {
  S.pendingMfa = null;
}

const DUO_TTL = 5 * 60_000;

/**
 * Duo Universal Prompt for the pending two-factor challenge: opens it in a tab (the popup closes), then asks the server
 * until it's done. The challenge only lives in memory; the storage read keeps the service worker awake meanwhile.
 */
export async function startDuo() {
  const p = S.pendingMfa;
  if (!p) throw new ExtError(t("This sign-in attempt expired. Start again."), "mfa_expired");
  const { url, duoTx } = await p.api.duoStart(p.err.mfaToken).catch((e) => {
    if (e instanceof ApiError && e.code === "mfa_expired") S.pendingMfa = null;
    throw friendly(e, p.creds.serverUrl);
  });
  if (!/^https?:\/\//i.test(url)) throw new ExtError(t("The server sent an invalid Duo address."));
  const state: { waiting: boolean; error: string | null } = { waiting: true, error: null };
  p.duo = state;
  const tab = await chrome.tabs.create({ url });
  void (async () => {
    const until = Date.now() + DUO_TTL;
    while (S.pendingMfa === p && p.duo === state) {
      await new Promise((r) => setTimeout(r, 2000));
      await session.get("sess");
      if (S.pendingMfa !== p || p.duo !== state) return;
      try {
        const r = await p.err.complete({ duo: duoTx });
        if (S.pendingMfa !== p) return; // cancelled meanwhile
        S.pendingMfa = null;
        await finishLogin(p.api, r, p.creds);
        if (tab.id != null) await chrome.tabs.remove(tab.id).catch(() => {});
        return;
      } catch (e) {
        const again = (e instanceof ApiError && (e.code === "duo_pending" || unreachable(e))) || e instanceof NetworkError;
        if (again && Date.now() < until) continue;
        state.waiting = false;
        state.error = again ? t("Duo didn't answer in time. Try again.") : friendly(e, p.creds.serverUrl).message;
        // the challenge is gone, and the two-factor screen with it: say why on the sign-in screen
        if (e instanceof ApiError && e.code === "mfa_expired") {
          S.pendingMfa = null;
          S.signInError = state.error;
        }
        return;
      }
    }
  })();
}

/** Single sign-on finished (sso.ts): the device key opened the account key. */
export async function finishSso(api: ApiClient, r: { serverUrl: string; email: string; session: SessionInfo; keys: UnlockedKeyset }) {
  S.pendingMfa = null;
  S.ssoError = null;
  await finishLogin(api, { session: r.session, keys: r.keys, kdf: null }, { serverUrl: r.serverUrl, email: r.email, secretKey: null });
}

/** Gives up on a single sign-on in progress. */
async function clearSso() {
  S.ssoWaiting = false;
  S.ssoError = null;
  await session.remove(["sso", "ssoLink"]);
}
