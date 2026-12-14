/**
 * Account state for the extension: sign in (SRP + two-factor), unlock, lock, auto-lock, delta sync and the
 * offline copy.
 *
 * MV3 service workers are stopped when idle, so the session lives in chrome.storage.session (memory only,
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
 * Offline copy: chrome.storage.local "offline" holds an OfflineCopy (@openpassword/core) of the signed-in account —
 * ciphertext only (the encrypted keyset, wrapped vault keys and encrypted items, exactly as the server
 * stores them), so it survives browser restarts and lock. It is rewritten after syncs that change something
 * and deleted on sign-out, when switching account or server, and when the server rejects the session (401).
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
  login,
  mergeSyncRecords,
  missingPermission,
  permissionsForSave,
  syncChangesRecords,
  toB64,
  unlockKeyset,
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
import { wipeDevices } from "./devicekeys.ts";
import { DEFAULT_SERVER_URL, DEFAULT_SETTINGS, ExtError, type Phase, type PublicState, type Settings } from "../shared/messages.ts";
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

/** chrome.storage.session "sess" */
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

export const S = {
  config: { serverUrl: DEFAULT_SERVER_URL, email: null, secretKey: null, userId: null, userName: null, accountName: null, stamp: null } as Config,
  settings: { ...DEFAULT_SETTINGS } as Settings,
  api: null as ApiClient | null,
  ring: null as ExtKeyRing | null,
  /** the server session, kept while locked */
  sess: null as StoredSession | null,
  items: {} as Record<string, Item>,
  vaults: [] as Vault[],
  /** encrypted records behind `items`/`vaults` (cached in storage.session) */
  records: {} as Record<string, ItemRecord>,
  vaultRecords: [] as VaultRecord[],
  syncAt: 0,
  travelMode: false,
  lastSyncedAt: null as number | null,
  /** unlocked from (or kept on) the offline copy because the server can't be reached: read-only */
  offline: false,
  /** offline without a server session, and the server answers again: unlocking again reconnects */
  reconnect: false,
  /** the offline copy in storage.local holds exactly `records` (false: missing, older or unknown) */
  copySaved: false,
  syncError: null as string | null,
  lockReason: null as string | null,
  policyAutoLock: null as number | null,
  pendingMfa: null as { err: MfaRequiredError; api: ApiClient; creds: Creds; duo?: { waiting: boolean; error: string | null } } | null,
  /** a single sign-on is waiting for this browser to be approved */
  ssoWaiting: false,
  ssoError: null as string | null,
  /** in-memory mirror of prefs().lastUsed while unlocked */
  lastUsed: {} as Record<string, number>,
};

/** `stamp`: the stored credentialStamp, sent when signing in with the stored Secret Key (never with one just typed) */
type Creds = { serverUrl: string; email: string; secretKey: string; stamp?: string | null };

/** fetch() itself failed: no network, DNS, connection refused or reset */
class NetworkError extends Error {}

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
    throw new NetworkError(e instanceof Error ? e.message : String(e));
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
export const offlineError = () => new ExtError(t(S.reconnect ? RECONNECT_MESSAGE : OFFLINE_MESSAGE), "offline");

export const phase = (): Phase => (S.ring ? "unlocked" : S.config.email && (S.config.secretKey || S.config.sso) ? "locked" : "setup");

export function publicState(): PublicState {
  return {
    phase: phase(),
    serverUrl: S.config.serverUrl,
    email: S.config.email,
    userName: S.config.userName,
    accountName: S.config.accountName,
    mfaPending: !!S.pendingMfa,
    mfa: S.pendingMfa
      ? { totp: S.pendingMfa.err.methods.totp || S.pendingMfa.err.methods.securityKeys > 0, duo: !!S.pendingMfa.err.methods.duo, duoWaiting: !!S.pendingMfa.duo?.waiting, duoError: S.pendingMfa.duo?.error ?? null }
      : null,
    sso: !!S.config.sso,
    ssoWaiting: S.ssoWaiting,
    ssoError: S.ssoError,
    settings: S.settings,
    policyAutoLockMinutes: S.policyAutoLock,
    lastSyncedAt: S.lastSyncedAt,
    syncError: S.syncError,
    lockReason: S.lockReason,
    offline: S.offline && !!S.ring,
    reconnect: S.reconnect && !!S.ring,
  };
}

export function serverOrigin(): string | null {
  try {
    return new URL(S.config.serverUrl).origin;
  } catch {
    return null;
  }
}

const lockListeners: (() => void)[] = [];
export const onLock = (fn: () => void) => lockListeners.push(fn);
const unlockListeners: (() => void)[] = [];
export const onUnlock = (fn: () => void) => unlockListeners.push(fn);
/**
 * Vaults went away at a sync (Travel Mode hid them, or access was removed): their keys and items are already gone
 * from memory; listeners drop whatever else they keep about them (logos, prompts, frames).
 */
const vaultsGoneListeners: ((vaultIds: string[]) => void | Promise<void>)[] = [];
export const onVaultsGone = (fn: (vaultIds: string[]) => void | Promise<void>) => vaultsGoneListeners.push(fn);

// ───────────────────────────── errors ─────────────────────────────

export function friendly(e: unknown): ExtError {
  if (e instanceof ExtError) return e;
  if (e instanceof CredentialsChangedError) return new ExtError(e.message, e.kind === "password" ? "bad_password" : "credentials_changed");
  if (e instanceof SsoRequiredError) return new ExtError(t("This account signs in with single sign-on. Use Sign in with SSO."), "sso");
  if (e instanceof ServerProofError) return new ExtError(e.message, "server_proof");
  if (e instanceof OfflinePasswordError) return new ExtError(t("Incorrect password."), "bad_password");
  if (e instanceof ApiError && unreachable(e)) return new ExtError(t("Can't reach the server at {url} ({status} {error}). Try again later.", { url: S.config.serverUrl, status: e.status, error: e.message || t("error") }), "network");
  if (e instanceof ApiError) return new ExtError(e.message || t("Server error ({status})", { status: e.status }), e.code);
  if (e instanceof NetworkError || e instanceof TypeError) return new ExtError(t("Can't reach the server at {url}. Check the address and your connection.", { url: S.config.serverUrl }), "network");
  if (e instanceof DOMException && (e.name === "TimeoutError" || e.name === "AbortError")) return new ExtError(t("The server didn't respond in time. Try again."), "network");
  console.error("OpenPassword:", e);
  return new ExtError(e instanceof Error ? e.message : t("Something went wrong. Try again."));
}

// ───────────────────────────── persistence ─────────────────────────────

const local = chrome.storage.local;
const session = chrome.storage.session;

async function saveConfig() {
  await local.set({ config: S.config });
}

async function persistSession() {
  const sess = S.sess;
  const ring = S.ring;
  if (!sess) return;
  let vaultKeys: Record<string, string> | null = null;
  if (ring) {
    vaultKeys = {};
    for (const [id, key] of ring.vaultKeys) vaultKeys[id] = toB64(await exportAesKey(key));
  }
  // locked or signed out while exporting: never write keys back
  if (S.sess !== sess || S.ring !== ring) return;
  sess.vaultKeys = vaultKeys;
  sess.policyAutoLock = S.policyAutoLock;
  sess.offline = !!ring && S.offline;
  await session.set({ sess });
}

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

async function persistCache(ring: ExtKeyRing) {
  if (S.ring !== ring) return;
  const cache: RecordCache = {
    syncAt: S.syncAt,
    vaults: S.vaultRecords,
    items: Object.values(S.records),
    travelMode: S.travelMode,
    lastSyncedAt: S.lastSyncedAt,
    copySaved: S.copySaved,
  };
  // storage.session has a quota (10 MB): very large vaults just do full syncs
  await session.set({ cache }).catch(() => session.remove("cache"));
}

// ───────────── offline copy (chrome.storage.local, ciphertext only) ─────────────

const COPY_KEY = "offline";
/** when a sync last confirmed the copy is current (a sync that changes nothing doesn't rewrite the copy) */
const COPY_SYNCED_KEY = "offlineSyncedAt";
/** bumped by deleteCopy(), so a write that was already under way never brings a deleted copy back */
let copyGen = 0;

const heldRecords = (): OfflineRecords => ({ serverTime: S.syncAt, vaults: S.vaultRecords, items: Object.values(S.records), travelMode: S.travelMode });

/** The offline copy for the configured account, or null. */
async function loadCopy(): Promise<OfflineCopy | null> {
  const { [COPY_KEY]: c } = (await local.get(COPY_KEY)) as { [COPY_KEY]?: OfflineCopy };
  const { userId, email } = S.config;
  if (!c || c.version !== OFFLINE_COPY_VERSION || !userId || c.userId !== userId || c.email !== email) return null;
  if (!c.keyset || !c.kdf || !Array.isArray(c.vaults) || !Array.isArray(c.items)) return null;
  return c;
}

async function deleteCopy() {
  copyGen++;
  S.copySaved = false;
  await local.remove([COPY_KEY, COPY_SYNCED_KEY]);
}

/** Writes what `S.records` holds as the offline copy. On a storage error (quota) the copy is dropped and the extension carries on without it. */
async function saveCopy(ring: ExtKeyRing) {
  let profile = S.sess?.profile;
  if (!profile && S.api && S.ring === ring) {
    // a session from an older build: fetch the account details once
    profile = await S.api
      .me()
      .then((me) => ({ user: me.user, account: me.account, policies: me.policies }))
      .catch(() => null);
    if (profile && S.sess && S.ring === ring) S.sess.profile = profile;
  }
  const sess = S.sess;
  const { userId, email } = S.config;
  // nothing changes between these checks and local.set() below (no await), so a lock or sign-out can't slip in between
  if (S.ring !== ring || !sess?.keyset || !sess.kdf || !profile || !userId || !email || sess.userId !== userId) return;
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
    ...heldRecords(),
  };
  const gen = copyGen;
  try {
    await local.set({ [COPY_KEY]: copy, [COPY_SYNCED_KEY]: S.lastSyncedAt ?? copy.savedAt });
    if (gen === copyGen && S.ring === ring) S.copySaved = true;
  } catch (e) {
    console.warn("OpenPassword: couldn't save the offline copy; carrying on without it", e);
    S.copySaved = false;
    if (gen === copyGen) await local.remove([COPY_KEY, COPY_SYNCED_KEY]).catch(() => {});
  }
}

/** Puts the records of an offline copy (already decrypted into `state`) in memory. */
async function useCopy(ring: ExtKeyRing, copy: OfflineCopy, state: SyncState) {
  if (S.ring !== ring) return;
  const { [COPY_SYNCED_KEY]: syncedAt } = (await local.get(COPY_SYNCED_KEY)) as { [COPY_SYNCED_KEY]?: number };
  if (S.ring !== ring) return;
  S.items = state.items;
  S.vaults = state.vaults;
  S.records = Object.fromEntries(copy.items.map((i) => [i.id, i]));
  S.vaultRecords = copy.vaults;
  S.syncAt = copy.serverTime;
  S.travelMode = copy.travelMode;
  S.lastSyncedAt = typeof syncedAt === "number" ? syncedAt : copy.savedAt;
  S.copySaved = true;
  if (S.sess && !S.sess.profile) S.sess.profile = { user: copy.user, account: copy.account, policies: copy.policies };
  await persistCache(ring);
  for (const fn of syncListeners) await fn();
}

const copyAsSync = (copy: OfflineCopy): SyncResponse => ({
  serverTime: copy.serverTime,
  vaults: copy.vaults,
  items: copy.items,
  travelMode: copy.travelMode,
  recoveryPublicKey: null,
});

// ───────────── private preferences (encrypted with the Personal vault key) ─────────────

/** usage ranking and "never save" sites (per kind of item): kept on disk only encrypted, readable only while unlocked */
interface PrivatePrefs {
  lastUsed: Record<string, number>;
  /** sites where logins are never offered for saving */
  neverSave: string[];
  neverSaveCards?: string[];
  neverSaveIdentities?: string[];
  /** sites where "Sign in with …" isn't offered for saving */
  neverSaveSocial?: string[];
}
export type SaveKind = "login" | "card" | "identity" | "social";
const NEVER_KEY = { login: "neverSave", card: "neverSaveCards", identity: "neverSaveIdentities", social: "neverSaveSocial" } as const;
const PREFS_AAD = "opw-extension-prefs";
let prefsLoaded: Promise<PrivatePrefs> | null = null;

export function prefs(): Promise<PrivatePrefs> {
  const ring = S.ring;
  if (!ring) return Promise.resolve({ lastUsed: {}, neverSave: [] });
  prefsLoaded ??= (async () => {
    const empty: PrivatePrefs = { lastUsed: {}, neverSave: [] };
    const { prefs: blob } = (await local.get("prefs")) as { prefs?: { vaultId: string; enc: EncBlob } };
    const key = blob && ring?.vaultKeys.get(blob.vaultId);
    if (!blob || !key) return empty;
    try {
      return { ...empty, ...(await decryptJSON<PrivatePrefs>(key, blob.enc, PREFS_AAD)) };
    } catch {
      return empty;
    }
  })().then((p) => {
    if (S.ring === ring) S.lastUsed = p.lastUsed;
    return p;
  });
  return prefsLoaded;
}

/** The vault whose key encrypts the private preferences (Personal, else the first: guests have none). */
const prefsVault = (): Vault | null => prefsVaultOf(S.vaults);

async function savePrefs(p: PrivatePrefs) {
  const vault = prefsVault();
  const key = vault && S.ring?.vaultKeys.get(vault.id);
  if (!vault || !key) return;
  await local.set({ prefs: { vaultId: vault.id, enc: await encryptJSON(key, p, PREFS_AAD) } });
}

export async function markUsed(itemId: string) {
  const p = await prefs();
  p.lastUsed = Object.fromEntries(Object.entries({ ...p.lastUsed, [itemId]: Date.now() }).sort((a, b) => b[1] - a[1]).slice(0, 500));
  S.lastUsed = p.lastUsed;
  await savePrefs(p);
}

export async function neverSaveHosts(kind: SaveKind = "login"): Promise<string[]> {
  return (await prefs())[NEVER_KEY[kind]] ?? [];
}

export async function addNeverSave(host: string, kind: SaveKind = "login") {
  const p = await prefs();
  const list = p[NEVER_KEY[kind]] ?? [];
  if (!list.includes(host)) p[NEVER_KEY[kind]] = [...list, host];
  await savePrefs(p);
}

export async function saveSettings(patch: Partial<Settings>) {
  S.settings = { ...S.settings, ...patch };
  if (typeof S.settings.autoLockMinutes !== "number" || S.settings.autoLockMinutes < 0) S.settings.autoLockMinutes = DEFAULT_SETTINGS.autoLockMinutes;
  await local.set({ settings: S.settings });
  if (patch.language) await initI18n(S.settings.language);
  applyIdleSettings();
}

/** Effective auto-lock minutes: the local setting, capped by the account policy. 0 = never. */
export function autoLockMinutes(): number {
  const mine = S.settings.autoLockMinutes;
  const policy = S.policyAutoLock;
  if (!policy) return mine;
  return mine === 0 ? policy : Math.min(mine, policy);
}

export function applyIdleSettings() {
  const m = autoLockMinutes();
  // detection interval is in seconds (min 15); Safari has no idle API (index.ts locks on inactivity instead)
  chrome.idle?.setDetectionInterval(Math.max(15, Math.round((m || 60) * 60)));
}

// ───────────────────────────── startup ─────────────────────────────

/** loads items after a worker restart: from the record cache plus a delta sync (lazily, when first needed) */
let firstSync: Promise<void> | null = null;

async function init() {
  try {
    await session.setAccessLevel({ accessLevel: "TRUSTED_CONTEXTS" });
  } catch {
    /* older browsers: trusted-only is the default */
  }
  const got = await local.get(["config", "settings"]);
  if (got.config) S.config = { ...S.config, ...(got.config as Config) };
  if (got.settings) S.settings = { ...DEFAULT_SETTINGS, ...(got.settings as Settings) };
  await initI18n(S.settings.language).catch(() => {});
  await local.remove(["lastUsed", "neverSave", "pkIndex"]); // plaintext keys from earlier builds
  const { sess, ssoLink } = (await session.get(["sess", "ssoLink"])) as { sess?: StoredSession; ssoLink?: unknown };
  S.ssoWaiting = !!ssoLink;
  // a session without a token only exists while unlocked from the offline copy
  const usable = sess && (sess.token || sess.vaultKeys);
  if (usable && S.config.email && sess.serverUrl === S.config.serverUrl && sess.userId === S.config.userId) {
    S.sess = sess;
    S.policyAutoLock = sess.policyAutoLock;
    if (sess.vaultKeys) await resume(sess.vaultKeys);
  } else if (sess) await session.remove("sess");
  applyIdleSettings();
}

async function resume(vaultKeys: Record<string, string>) {
  const sess = S.sess!;
  const ring = new ExtKeyRing(null);
  for (const [id, raw] of Object.entries(vaultKeys)) ring.vaultKeys.set(id, await importAesKey(fromB64(raw), true));
  S.api = sess.token ? newApi(sess.serverUrl, sess.token) : null;
  S.ring = ring;
  S.offline = !!sess.offline || !sess.token;
  firstSync = null; // items are loaded when something needs them (alarms that only check idle state don't)
}

async function restoreItems() {
  const ring = S.ring;
  if (!ring) return;
  const { cache } = (await session.get("cache")) as { cache?: RecordCache };
  if (cache && cache.vaults.every((v) => ring.vaultKeys.has(v.id))) {
    const r: SyncResponse = { serverTime: cache.syncAt, vaults: cache.vaults, items: cache.items, travelMode: !!cache.travelMode, recoveryPublicKey: null };
    const res = await applySync(ring, r, {}, true);
    if (S.ring !== ring) return;
    S.items = res.items;
    S.vaults = res.vaults;
    S.records = Object.fromEntries(cache.items.map((i) => [i.id, i]));
    S.vaultRecords = cache.vaults;
    S.syncAt = cache.syncAt;
    S.travelMode = !!cache.travelMode;
    S.lastSyncedAt = cache.lastSyncedAt ?? null;
    S.copySaved = !!cache.copySaved;
    await sync(false);
    return;
  }
  // no record cache (too large for storage.session): the offline copy has the same records
  const copy = await loadCopy();
  if (copy && copy.vaults.every((v) => ring.vaultKeys.has(v.id))) {
    const state = await applySync(ring, copyAsSync(copy), {}, true);
    await useCopy(ring, copy, state);
    if (S.ring !== ring) return;
    await sync(false);
  } else await sync(true);
}

export const ready: Promise<void> = init().catch((e) => console.error("OpenPassword: init failed", e));

/** Resolves once items are loaded (or after 10 s if the server is slow). */
export function synced(): Promise<void> {
  if (!S.ring) return Promise.resolve();
  firstSync ??= restoreItems();
  return Promise.race([firstSync, new Promise<void>((r) => setTimeout(r, 10_000))]);
}

// ───────────────────────────── sign in / unlock / lock ─────────────────────────────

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
 * Full sign-in: SRP handshake, then two-factor if the account has it. With `offlineFallback` (unlocking the
 * configured account), an unreachable server opens the offline copy instead.
 */
async function signInFully(creds: Creds, password: string, offlineFallback = false): Promise<{ mfa: boolean; offline?: boolean }> {
  const api = newApi(creds.serverUrl);
  try {
    const r = await login(api, { email: creds.email, secretKey: creds.secretKey, password, stamp: creds.stamp }, deviceName());
    await finishLogin(api, r, creds);
    return { mfa: false };
  } catch (e) {
    if (e instanceof MfaRequiredError) {
      S.pendingMfa = { err: e, api, creds };
      return { mfa: true };
    }
    if (offlineFallback && unreachable(e)) return unlockFromCopy(creds, password, e);
    // the Secret Key was replaced on another device (or the account recovered): the stored one can't work any more
    if (e instanceof CredentialsChangedError && e.kind !== "password") await forgetAccountData(e.message);
    throw friendly(e);
  }
}

export async function signIn(input: { serverUrl: string; email: string; secretKey: string; password: string }) {
  const serverUrl = normalizeServerUrl(input.serverUrl);
  const email = input.email.trim().toLowerCase();
  if (!/^[^\s@]+@[^\s@]+$/.test(email)) throw new ExtError(t("Enter your email address."));
  if (!isValidSecretKey(input.secretKey)) throw new ExtError(t("That doesn't look like a valid Secret Key. It starts with K2- and has 7 groups."));
  if (!input.password) throw new ExtError(t("Enter your account password."));
  await dropSession(); // a different account or server starts from scratch
  await deleteCopy();
  await forgetDeviceTrust();
  return signInFully({ serverUrl, email, secretKey: formatSecretKey(input.secretKey) }, input.password);
}

const noCopyError = (cause: unknown) =>
  new ExtError(t("{reason} This browser has no offline copy of your vault yet, so OpenPassword can't unlock until it can reach the server.", { reason: friendly(cause).message }), "network");

export async function unlock(password: string): Promise<{ mfa: boolean; offline?: boolean }> {
  const { serverUrl, email, secretKey } = S.config;
  if (!email || !secretKey) throw new ExtError(t("Sign in first."));
  if (!password) throw new ExtError(t("Enter your account password."));
  const creds = { serverUrl, email, secretKey, stamp: S.config.stamp ?? null };
  const sess = S.sess;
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
      const ring = new ExtKeyRing(keys);
      S.api = newApi(sess.serverUrl, sess.token);
      S.ring = ring;
      S.offline = false;
      S.reconnect = false;
      S.lockReason = null;
      const r = await sync(true);
      if (r === "offline" && S.ring === ring) {
        // the server can't be reached: show the offline copy (read-only) and keep the session for later
        const copy = await loadCopy();
        if (!copy) {
          await lock();
          throw noCopyError(new NetworkError("unreachable"));
        }
        await useCopy(ring, copy, await applySync(ring, copyAsSync(copy), {}, true));
      }
      firstSync = Promise.resolve();
      if (phase() === "unlocked") {
        await persistSession();
        for (const fn of unlockListeners) fn();
        return { mfa: false, offline: S.offline };
      }
      // the server ended the session and this device's details are out of date (new Secret Key, device removed):
      // it forgot them, so the person signs in again with the new ones
      if (!S.config.secretKey) throw new ExtError(S.lockReason ?? t("Sign in again."), "credentials_changed");
      // the server ended the session meanwhile: sign in again
    }
  }
  return signInFully(creds, password, true);
}

/**
 * The server can't be reached and there's no usable session: unlock the offline copy. The password (and
 * Secret Key) are checked by decrypting the keyset; a wrong one throws "Incorrect password."
 */
async function unlockFromCopy(creds: Creds, password: string, cause: unknown): Promise<{ mfa: false; offline: true }> {
  const copy = await loadCopy();
  if (!copy) throw noCopyError(cause);
  const opened = await unlockOfflineCopy(copy, password, creds.secretKey).catch((e) => {
    throw friendly(e);
  });
  const ring = new ExtKeyRing(opened.keys);
  for (const [id, k] of opened.ring.vaultKeys) ring.vaultKeys.set(id, k);
  for (const [id, k] of opened.ring.groupPrivateKeys) ring.groupPrivateKeys.set(id, k);
  const profile: Profile = { user: copy.user, account: copy.account, policies: copy.policies };
  // a server session we couldn't reach is kept for reconnecting; otherwise this one has no token
  const kept = S.sess?.token && S.sess.serverUrl === creds.serverUrl && S.sess.userId === copy.userId ? S.sess : null;
  S.sess = kept ?? {
    token: null,
    serverUrl: creds.serverUrl,
    userId: copy.userId,
    policyAutoLock: copy.policies?.autoLockMinutes || null,
    keyset: copy.keyset,
    kdf: copy.kdf,
    vaultKeys: null,
    profile,
    offline: true,
  };
  S.sess.profile ??= profile;
  S.api = kept?.token ? newApi(kept.serverUrl, kept.token) : null;
  S.ring = ring;
  S.offline = true;
  S.reconnect = false;
  S.lockReason = null;
  S.syncError = null;
  S.policyAutoLock = S.sess.policyAutoLock ?? (copy.policies?.autoLockMinutes || null);
  applyIdleSettings();
  await useCopy(ring, copy, opened.state);
  firstSync = Promise.resolve();
  await persistSession();
  for (const fn of unlockListeners) fn();
  return { mfa: false, offline: true };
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
    throw friendly(e);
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
    throw friendly(e);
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
        state.error = again ? t("Duo didn't answer in time. Try again.") : friendly(e).message;
        // the challenge is gone, and the two-factor screen with it: say why on the sign-in screen
        if (e instanceof ApiError && e.code === "mfa_expired") {
          S.pendingMfa = null;
          S.lockReason = state.error;
        }
        return;
      }
    }
  })();
}

/** Single sign-on finished (sso.ts): the device key opened the account key. */
export async function finishSso(api: ApiClient, r: { serverUrl: string; email: string; session: SessionInfo; keys: UnlockedKeyset }) {
  const old = S.sess;
  S.pendingMfa = null;
  S.ssoError = null;
  await finishLogin(api, { session: r.session, keys: r.keys, kdf: null }, { serverUrl: r.serverUrl, email: r.email, secretKey: null });
  await deleteCopy(); // never a password account's copy next to an SSO session
  // each unlock is a new server session: end the one kept while locked
  if (old?.token && old.token !== r.session.token) void newApi(old.serverUrl, old.token).signout().catch(() => {});
}

/** Locked single sign-on account: has the server ended the kept session (device removed: delete the device key)? */
export async function checkLockedSession() {
  const sess = S.sess;
  if (!S.config.sso || S.ring || !sess?.token) return;
  try {
    await newApi(sess.serverUrl, sess.token).me();
  } catch (e) {
    if (e instanceof ApiError && e.status === 401 && S.sess === sess && !S.ring) await sessionEnded(e);
  }
}

/** Forgets the device keys and any sign-in in progress. */
async function forgetDeviceTrust() {
  S.ssoWaiting = false;
  S.ssoError = null;
  await session.remove(["sso", "ssoLink"]);
  await wipeDevices();
}

async function finishLogin(api: ApiClient, r: Pick<LoginResult, "session" | "keys"> & { kdf: LoginResult["kdf"] | null }, creds: Omit<Creds, "secretKey"> & { secretKey: string | null }) {
  const switching = S.config.email !== creds.email || S.config.serverUrl !== creds.serverUrl || (S.config.userId !== null && S.config.userId !== r.session.user.id);
  if (switching) await deleteCopy();
  S.config = {
    serverUrl: creds.serverUrl,
    email: creds.email,
    secretKey: creds.secretKey,
    sso: creds.secretKey === null,
    userId: r.session.user.id,
    userName: r.session.user.name,
    accountName: r.session.account.name,
    stamp: r.session.credentialStamp ?? null,
  };
  await saveConfig();
  if (switching) {
    await local.remove("prefs");
    await session.remove("pkIndex");
  }
  const profile: Profile = { user: r.session.user, account: r.session.account, policies: null };
  S.sess = { token: r.session.token, serverUrl: creds.serverUrl, userId: r.session.user.id, policyAutoLock: null, keyset: r.session.keyset, kdf: r.kdf, vaultKeys: null, profile };
  const ring = new ExtKeyRing(r.keys);
  S.api = api;
  S.ring = ring;
  S.items = {};
  S.vaults = [];
  S.records = {};
  S.vaultRecords = [];
  S.syncAt = 0;
  S.offline = false;
  S.reconnect = false;
  S.copySaved = false;
  S.lockReason = null;
  try {
    const me = await api.me();
    profile.policies = me.policies ?? null;
    S.policyAutoLock = me.policies?.autoLockMinutes || null;
  } catch {
    S.policyAutoLock = null;
  }
  applyIdleSettings();
  const res = await sync(true);
  if (res === "offline" && S.ring === ring) {
    // signed in, then the server went away: the offline copy (if this account has one) beats an empty vault
    const copy = await loadCopy();
    if (copy) await useCopy(ring, copy, await applySync(ring, copyAsSync(copy), {}, true));
  }
  firstSync = Promise.resolve();
  await persistSession();
  for (const fn of unlockListeners) fn();
}

function clearUnlocked() {
  S.api = null;
  S.ring = null;
  S.items = {};
  S.vaults = [];
  S.records = {};
  S.vaultRecords = [];
  S.lastUsed = {};
  prefsLoaded = null;
  firstSync = null;
  S.syncAt = 0;
  S.travelMode = false;
  S.syncError = null;
  S.pendingMfa = null;
  S.offline = false;
  S.reconnect = false;
  S.copySaved = false;
}

/**
 * Locks: vault keys and items are forgotten; the server session stays for the next unlock, and so does the
 * offline copy (it is encrypted). A session without a token (offline copy only) is dropped.
 */
export async function lock(reason: string | null = null) {
  void flushUsage(); // the server session stays, so reports already queued still go
  clearUnlocked();
  S.lockReason = reason;
  await session.remove(UNLOCKED_STATE);
  if (S.sess?.token) {
    S.sess.vaultKeys = null;
    S.sess.offline = false;
    await session.set({ sess: S.sess });
  } else {
    S.sess = null;
    await session.remove("sess");
  }
  for (const fn of lockListeners) fn();
}

/** Offline without a server session and the server is back: lock, so unlocking signs in again. */
export async function lockToReconnect() {
  await lock(t("Unlock OpenPassword to reconnect to your server."));
}

/** session-storage entries that only make sense while unlocked (the clipboard-clear hash survives) */
const UNLOCKED_STATE = ["prompts", "pkRequests", "cache", "icons", "iconsOff", "socialFlows"];

/** Ends the server session too (sign out, or the server rejected the token). */
async function dropSession() {
  const token = S.sess?.token;
  const serverUrl = S.sess?.serverUrl;
  S.sess = null;
  usageQueue.length = 0;
  clearUnlocked();
  await session.remove(["sess", "pkIndex", ...UNLOCKED_STATE]);
  for (const fn of lockListeners) fn();
  if (token && serverUrl) await newApi(serverUrl, token).signout().catch(() => {});
}

/**
 * This device's sign-in details are out of date (the Secret Key was replaced on another device, or the account was
 * recovered with a recovery code) or the device was removed from the account: delete what it keeps for the account —
 * the offline copy, the session, the encrypted preferences and the Secret Key — and ask for a new sign-in with the
 * new details (the server address and email stay filled in).
 */
async function forgetAccountData(message: string) {
  await deleteCopy();
  if (S.sess || S.ring) await dropSession();
  await local.remove("prefs");
  S.config = { ...S.config, secretKey: null, sso: false, stamp: null };
  await saveConfig();
  await forgetDeviceTrust();
  S.lockReason = message;
}

/**
 * The server rejected the session (401). A session it ended on purpose comes as `session_revoked` with the reason
 * (signed out elsewhere, password or Secret Key changed, device removed…) and `wipe` when the device should delete
 * what it keeps for the account.
 */
async function sessionEnded(e: ApiError) {
  const revoked = e.code === "session_revoked";
  if (revokedForgets(e)) {
    await forgetAccountData(e.message || t("Sign in to OpenPassword again."));
    return;
  }
  await deleteCopy();
  await dropSession();
  S.lockReason = revoked && e.message ? e.message : t("Your session ended. Unlock OpenPassword to sign in again.");
}

export async function signOut() {
  await deleteCopy();
  await dropSession();
  S.lockReason = null;
  S.config = { ...S.config, email: null, secretKey: null, sso: false, userId: null, userName: null, accountName: null, stamp: null };
  await forgetDeviceTrust();
  await saveConfig();
  await local.remove("prefs");
}

// ───────────────────────────── sync ─────────────────────────────

/** ok: synced; offline: the server can't be reached; ended: it rejected the session; reconnect: it answers again, but there's no session */
export type SyncResult = "ok" | "offline" | "ended" | "error" | "reconnect" | "skipped";

let syncing: { ring: ExtKeyRing; p: Promise<SyncResult> } | null = null;
const syncListeners: (() => void | Promise<void>)[] = [];
export const onSync = (fn: () => void | Promise<void>) => syncListeners.push(fn);

/** The server stopped answering: keep what we have, read-only. */
async function goOffline(ring: ExtKeyRing) {
  if (S.ring !== ring || S.offline) return;
  S.offline = true;
  await persistSession();
}

/** when sync() or probe() last asked the server */
let lastTry = 0;

export function sync(full = false): Promise<SyncResult> {
  const ring = S.ring;
  if (!ring) return Promise.resolve("skipped");
  if (!S.api) return probe();
  if (syncing?.ring === ring) return syncing.p;
  const api = S.api;
  lastTry = Date.now();
  const p = (async (): Promise<SyncResult> => {
    try {
      const r = await api.sync(full ? undefined : S.syncAt || undefined);
      if (S.ring !== ring) return "skipped"; // locked meanwhile
      if (!ring.canUnwrap && r.vaults.some((v) => !ring.vaultKeys.has(v.id))) {
        await lock(t("You were given access to a new vault. Unlock OpenPassword to open it."));
        return "skipped";
      }
      const keyIds = () => [...ring.vaultKeys.keys()].sort().join();
      const before = keyIds();
      // vaults I had that the server no longer sends: hidden by Travel Mode, or access removed
      const gone = goneVaultIds([...S.vaults.map((v) => v.id), ...ring.vaultKeys.keys()], r.vaults);
      const travelOn = r.travelMode && !S.travelMode;
      // the private preferences may be encrypted with a vault that's going away: read them while its key is here
      if (gone.length) await prefs();
      if (S.ring !== ring) return "skipped";
      const res = await applySync(ring, r, S.items, full);
      if (S.ring !== ring) return "skipped";
      const prev = heldRecords();
      const next = mergeSyncRecords(prev, r, full);
      const changed = syncChangesRecords(prev, r, full);
      const wasOffline = S.offline;
      S.items = res.items;
      S.vaults = res.vaults;
      S.records = Object.fromEntries(next.items.map((i) => [i.id, i]));
      S.vaultRecords = next.vaults;
      S.syncAt = next.serverTime;
      S.travelMode = next.travelMode;
      S.lastSyncedAt = Date.now();
      S.syncError = null;
      S.offline = false;
      S.reconnect = false;
      // storage.session keeps unwrapped vault keys: rewrite them whenever the set changed (a hidden vault's key goes)
      if (keyIds() !== before || full || wasOffline) await persistSession();
      // the offline copy (storage.local) and the record cache (storage.session) hold exactly what the server sent
      if (changed || !S.copySaved || gone.length) await saveCopy(ring);
      else if (S.ring === ring) await local.set({ [COPY_SYNCED_KEY]: S.lastSyncedAt }).catch(() => {}); // the copy is still current
      await persistCache(ring);
      if ((gone.length || travelOn) && S.ring === ring) await vaultsGone(ring, gone);
      for (const fn of syncListeners) await fn();
      if (usageQueue.length) void flushUsage();
      return "ok";
    } catch (e) {
      if (e instanceof ApiError && e.status === 401) {
        if (S.sess?.token !== api.token) return "skipped"; // a newer session replaced this one meanwhile
        await sessionEnded(e);
        return "ended";
      }
      if (S.ring !== ring) return "skipped";
      if (unreachable(e)) {
        await goOffline(ring);
        return "offline";
      }
      S.syncError = friendly(e).message;
      return "error";
    }
  })().finally(() => {
    if (syncing?.p === p) syncing = null;
  });
  syncing = { ring, p };
  return p;
}

/**
 * Vaults are gone after a sync (Travel Mode hid them, or access was removed). Their keys, records and items are
 * already out of memory, storage.session (keys, record cache) and the offline copy; this also drops usage reports
 * not sent yet, rewrites the private preferences without the gone items (with a key that's still here), and lets
 * the rest of the extension forget logos, prompts and frames that named them.
 */
async function vaultsGone(ring: ExtKeyRing, vaultIds: string[]) {
  const ids = new Set(vaultIds);
  for (let i = usageQueue.length - 1; i >= 0; i--) if (ids.has(usageQueue[i].vaultId)) usageQueue.splice(i, 1);
  if (prefsLoaded) {
    const p = await prefsLoaded;
    if (S.ring !== ring) return;
    p.lastUsed = Object.fromEntries(Object.entries(p.lastUsed).filter(([id]) => !!S.items[id]));
    S.lastUsed = p.lastUsed;
    if (prefsVault()) await savePrefs(p).catch(() => {});
    else await local.remove("prefs");
  }
  for (const fn of vaultsGoneListeners) await fn(vaultIds);
}

let probing: Promise<SyncResult> | null = null;

/** Offline without a server session: checks whether the server answers again (then unlocking again reconnects). */
function probe(): Promise<SyncResult> {
  const ring = S.ring;
  if (!ring || !S.offline) return Promise.resolve("skipped");
  probing ??= (async (): Promise<SyncResult> => {
    lastTry = Date.now();
    let up = false;
    try {
      const res = await timedFetch(`${S.config.serverUrl}/api/health`, { cache: "no-store", credentials: "omit" });
      up = !(res.status >= 502 && res.status <= 504);
    } catch {
      up = false;
    }
    if (S.ring === ring) S.reconnect = up;
    return up ? "reconnect" : "offline";
  })().finally(() => {
    probing = null;
  });
  return probing;
}

/** Offline: try to reconnect (called every minute), unless something asked the server just now. */
export async function retryOffline() {
  await synced();
  if (S.offline && S.ring && Date.now() - lastTry > 30_000) await sync(false);
}

/** Before a change: offline, try to reconnect once; still offline, refuse clearly (nothing is queued). */
export async function ensureOnline() {
  if (!S.offline) return;
  await sync(false);
  if (S.offline && S.ring) throw offlineError();
}

// ───────────────────────────── items ─────────────────────────────

// ───────────── vault permissions (docs/vault-permissions.md; the server enforces the server-side ones too) ─────────────

export const vaultOf = (id: string): Vault | undefined => S.vaults.find((v) => v.id === id);

/** Where new items go: the first vault with Create items (Personal first), or null (see saveVaultOf). */
export const saveVault = (): Vault | null => saveVaultOf(S.vaults);

/** Saving changes to this item needs Edit items in its vault. */
export const canEdit = (item: Pick<Item, "vaultId">): boolean => canEditIn(S.vaults, item);

/** Revealing and copying passwords and other concealed fields (filling them is always allowed). */
export const canViewPasswords = (vaultId: string): boolean => vaultCan(vaultOf(vaultId), "view_and_copy_passwords");

const forbidden = (vaultName: string, label: string) =>
  new ExtError(t("You don't have permission to do that in “{vault}” (it needs “{permission}”). Ask someone who manages the vault.", { vault: vaultName, permission: t(label) }), "forbidden");

// ───────────── item usage reports (policies.itemUsageReporting): ids and kinds only, never values or titles ─────────────

const usageQueue: ItemUsageReport[] = [];
let usageTimer: ReturnType<typeof setTimeout> | null = null;
const USAGE_BATCH = 200;
const USAGE_MAX = 1000;

/** Queues a usage report (sent within seconds, in batches). Nothing is reported when the account turned it off. */
export function reportUsage(itemId: string, action: ItemUsageAction, field?: ItemUsageField) {
  const item = S.items[itemId];
  if (!item || !S.ring || !S.sess?.token) return;
  if (S.sess.profile?.policies?.itemUsageReporting === false) return;
  usageQueue.push({ itemId, vaultId: item.vaultId, action, ...(field ? { field } : {}) });
  if (usageQueue.length > USAGE_MAX) usageQueue.splice(0, usageQueue.length - USAGE_MAX);
  usageTimer ??= setTimeout(() => {
    usageTimer = null;
    void flushUsage();
  }, 2000);
}

/** Sends queued usage reports. Offline they wait (bounded) for the next successful sync. */
export async function flushUsage() {
  const sess = S.sess;
  if (!sess?.token || S.offline) return;
  const api = newApi(sess.serverUrl, sess.token);
  while (usageQueue.length && S.sess === sess) {
    const batch = usageQueue.splice(0, USAGE_BATCH);
    try {
      await api.reportItemUsage(batch);
    } catch (e) {
      if (unreachable(e)) usageQueue.unshift(...batch); // try again after the next sync
      return; // anything else (an ended session, an older server without the endpoint): dropped
    }
  }
}

async function putItem(item: Item): Promise<Item> {
  await ensureOnline();
  const api = S.api;
  const ring = S.ring;
  const key = ring?.vaultKeys.get(item.vaultId);
  if (!api || !ring || !key) throw new ExtError(t("OpenPassword is locked."), "locked");
  const { enc, state, trashedAt } = await encryptItem(key, item);
  let rec: ItemRecord;
  try {
    // fileIds: the attachments the item uses, so the server deletes them with it
    rec = await api.putItem(item.id, { vaultId: item.vaultId, enc, state, trashedAt, baseVersion: item.version, fileIds: itemFileIds(item) });
  } catch (e) {
    if (e instanceof ApiError && e.status === 401 && S.sess?.token === api.token) {
      await sessionEnded(e);
      throw new ExtError(t("{reason} Nothing was saved.", { reason: S.lockReason ?? t("Your session ended. Unlock OpenPassword to sign in again.") }), S.config.secretKey || S.config.sso ? "locked" : "credentials_changed");
    }
    if (unreachable(e)) {
      await goOffline(ring);
      throw offlineError();
    }
    throw e;
  }
  const saved = { ...item, version: rec.version };
  // locked while saving: the server has it, but nothing decrypted goes back into memory
  if (S.ring !== ring) return saved;
  S.items[item.id] = saved;
  S.records[item.id] = rec;
  // the next sync brings it too, but the offline copy should have it right away
  S.copySaved = false;
  void saveCopy(ring).then(() => persistCache(ring));
  return saved;
}

/** Creates a new item (version 0). Needs Create items in its vault. */
export async function createItem(item: Item): Promise<Item> {
  const miss = missingPermission(S.vaults, permissionsForSave(null, { vaultId: item.vaultId, state: itemState(item) }));
  if (miss) throw forbidden(miss.vaultName, miss.label);
  try {
    return await putItem({ ...item, version: 0 });
  } catch (e) {
    throw friendly(e);
  }
}

/** Updates an item; on a version conflict (409) re-syncs and applies the change to the latest copy. */
export async function updateItem(id: string, mutate: (current: Item) => Item): Promise<Item> {
  for (let attempt = 0; ; attempt++) {
    const cur = S.items[id];
    if (!cur) throw new ExtError(t("That item no longer exists."));
    const next = mutate(structuredClone(cur));
    // Edit items (and Archive / Delete items, or moving, when the change needs them)
    const miss = missingPermission(S.vaults, permissionsForSave({ vaultId: cur.vaultId, state: itemState(cur) }, { vaultId: next.vaultId, state: itemState(next) }));
    if (miss) throw forbidden(miss.vaultName, miss.label);
    try {
      return await putItem(next);
    } catch (e) {
      if (e instanceof ApiError && e.status === 409 && attempt < 2) {
        await sync(false);
        continue;
      }
      throw friendly(e);
    }
  }
}
