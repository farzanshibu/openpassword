/**
 * Account and vault state for the mobile app: sign in (SRP + two-factor, from @openpassword/core), unlock (password or
 * biometrics), lock, delta sync, the encrypted offline copy and read-only offline mode, item changes.
 *
 * Modelled on the browser extension's background/session.ts:
 *  - Signing in runs the full SRP handshake (+ two-factor). The server session token is kept in the Keychain /
 *    Keystore so later unlocks don't need a new sign-in, two-factor prompt or "new sign-in" email.
 *  - Unlocking with the password re-derives the account unlock key on the device (2SKD: PBKDF2 650k + Secret Key)
 *    and opens the encrypted keyset from the offline copy; unlocking with biometrics reads the account symmetric
 *    key from the Keychain/Keystore (biometric-protected) instead. Either way the keyset, vault keys and items are
 *    decrypted in memory only.
 *  - Locking forgets every key and every decrypted item; the token and the offline copy (ciphertext) stay.
 *  - When the server can't be reached the offline copy is used and the vault is read-only until a sync succeeds.
 *  - When the server rejects the session (401: device removed, person suspended…) the offline copy, token,
 *    biometric key and autofill index of that account are deleted.
 */
import * as Device from "expo-device";
import { Directory, File, Paths } from "expo-file-system";
import { AppState, Platform } from "react-native";
import { useSyncExternalStore } from "react";
import {
  ApiClient,
  ApiError,
  DEFAULT_POLICIES,
  KeyRing,
  MfaRequiredError,
  OFFLINE_COPY_VERSION,
  OfflinePasswordError,
  ServerProofError,
  SsoRequiredError,
  addShare,
  applySync,
  createShareSecret,
  decryptCollections,
  collectionIncludes,
  encryptCollection,
  decryptFile,
  deriveKeys,
  encryptFile,
  fileDigest,
  encryptItem,
  encryptJSON,
  endShares,
  formatSecretKey,
  fromB64,
  isValidSecretKey,
  itemFileIds,
  vaultCan,
  login,
  mergeSyncRecords,
  newId,
  normalizeServerUrl,
  rawSymKey,
  srpAuthenticate,
  syncChangesRecords,
  toB64,
  unlockKeyset,
  unlockKeysetWithSymKey,
  withHistory,
  type AccountInfo,
  type FileRef,
  type Item,
  type ItemRecord,
  type Collection,
  type CollectionData,
  type CollectionRecord,
  type Keyset,
  type LoginResult,
  type OfflineCopy,
  type OfflineRecords,
  type Policies,
  type ItemUsageAction,
  type ItemUsageField,
  type ItemUsageReport,
  type SessionEndReason,
  type VaultPermissionName,
  type ShareMeta,
  type ShareState,
  type StorageUsage,
  type SyncResponse,
  type UnlockedKeyset,
  type UserInfo,
  type Vault,
  type VaultRecord,
  publicKeyFingerprint,
  t,
  tn,
  type LocaleSetting,
} from "@openpassword/core";
import { biometricStore, readJSON, removeDir, removePath, secure, writeJSON } from "./storage";
import { applyLanguage, chooseLanguage } from "./i18n";

// ───────────────────────────── types ─────────────────────────────

export interface AccountConfig {
  /** the user's id on that server */
  id: string;
  serverUrl: string;
  email: string;
  userName: string;
  accountName: string;
  avatarColor: string;
  /** "Unlock with Face ID / fingerprint" is on for this account */
  biometrics: boolean;
  addedAt: number;
  /** when the account password was last entered on this device (biometric unlock asks for it again after a while) */
  lastPasswordAt?: number;
}

export interface Settings {
  currentAccountId: string | null;
  /** minutes of inactivity before locking; 0 = only the account policy (or never) */
  autoLockMinutes: number;
  /** lock as soon as the app goes to the background */
  lockOnBackground: boolean;
  appearance: "system" | "light" | "dark";
  /** the app's language; "system" follows the device */
  language: LocaleSetting;
  /** clear copied secrets from the clipboard after this many seconds (0 = never) */
  clipboardSeconds: number;
  /** keep the autofill index for the system autofill service / AutoFill extension */
  autofill: boolean;
  /** Android: show item names and usernames in autofill suggestions before unlocking */
  autofillPreviews: boolean;
  /** iOS: put usernames and domains in the QuickType bar (system credential identity store) */
  quickType: boolean;
  /** biometric unlock asks for the account password again after this many days */
  passwordEveryDays: number;
  /** iOS: item titles and user names in Spotlight (they leave the encrypted store: off by default) */
  spotlight: boolean;
  /** Home shows items saved near where the person is */
  nearby: boolean;
  /** local notifications for items about to expire, and whether they may name the item */
  expiryAlerts: boolean;
  expiryAlertTitles: boolean;
  /** lists show user names and card numbers only while touched */
  hideDetails: boolean;
  /** the watch app gets the items marked for it (AccountLocal.watchItems) */
  watch: boolean;
}

export const DEFAULT_SETTINGS: Settings = {
  currentAccountId: null,
  autoLockMinutes: 10,
  lockOnBackground: false,
  appearance: "system",
  language: "system",
  clipboardSeconds: 90,
  autofill: false,
  autofillPreviews: false,
  quickType: true,
  passwordEveryDays: 14,
  spotlight: false,
  nearby: false,
  expiryAlerts: false,
  expiryAlertTitles: false,
  hideDetails: false,
  watch: false,
};

/** What this device remembers for one account (opw/<account>/local.json): ids only, gone when it signs out. */
export interface AccountLocal {
  /** where new items go; absent: the Personal vault */
  defaultVault?: string;
  /** the collection this device shows; absent: every vault */
  collection?: string;
  /** items opened here, latest first */
  recent: string[];
  /** items marked "Show on Apple Watch" */
  watchItems: string[];
}

const NO_LOCAL: AccountLocal = { recent: [], watchItems: [] };
const RECENT_LIMIT = 15;

export type Phase = "loading" | "welcome" | "locked" | "unlocked";

export interface VaultState {
  phase: Phase;
  accounts: AccountConfig[];
  settings: Settings;
  items: Record<string, Item>;
  vaults: Vault[];
  /** my groupings of vaults (settable in every app); `local.collection` is the one shown */
  collections: Collection[];
  user: UserInfo | null;
  account: AccountInfo | null;
  policies: Policies;
  local: AccountLocal;
  travelMode: boolean;
  /** unlocked from the offline copy / the server can't be reached: read-only */
  offline: boolean;
  syncing: boolean;
  lastSyncedAt: number | null;
  syncError: string | null;
  lockReason: string | null;
  mfaPending: boolean;
  /** the pending second step is a Duo prompt (the account requires Duo) */
  mfaDuo: boolean;
  /** bumps on every change, for memoised selectors */
  rev: number;
}

export class UserError extends Error {
  code: string;
  constructor(message: string, code = "error") {
    super(message);
    this.code = code;
  }
}

// ───────────────────────────── store ─────────────────────────────

let state: VaultState = {
  phase: "loading",
  accounts: [],
  settings: DEFAULT_SETTINGS,
  items: {},
  vaults: [],
  collections: [],
  user: null,
  account: null,
  policies: DEFAULT_POLICIES,
  local: NO_LOCAL,
  travelMode: false,
  offline: false,
  syncing: false,
  lastSyncedAt: null,
  syncError: null,
  lockReason: null,
  mfaPending: false,
  mfaDuo: false,
  rev: 0,
};
const listeners = new Set<() => void>();

function set(patch: Partial<VaultState>) {
  state = { ...state, ...patch, rev: state.rev + 1 };
  for (const l of listeners) l();
}

export const getState = () => state;
export function subscribe(l: () => void) {
  listeners.add(l);
  return () => listeners.delete(l);
}
export function useVault<T>(sel: (s: VaultState) => T): T {
  return useSyncExternalStore(subscribe, () => sel(state));
}

/** In-memory session of the unlocked account. Never persisted as is. */
interface Session {
  accountId: string;
  serverUrl: string;
  email: string;
  secretKey: string;
  token: string | null;
  keyset: Keyset;
  kdf: { salt: string; iterations: number };
  profile: { user: UserInfo; account: AccountInfo; policies: Policies | null };
}

let sess: Session | null = null;
let ring: KeyRing | null = null;

/** My public key's fingerprint, for others to compare with what they see (null while locked). */
export const myKeyFingerprint = async () => (ring ? publicKeyFingerprint(ring.keys.publicKeyJwk) : null);
let api: ApiClient | null = null;
let records: Record<string, ItemRecord> = {};
let vaultRecords: VaultRecord[] = [];
let collectionRecords: CollectionRecord[] | undefined;
let syncAt = 0;
let copySaved = false;
let pendingMfa: { err: MfaRequiredError; api: ApiClient; creds: Creds; password: string; duoTx?: string } | null = null;

type Creds = { serverUrl: string; email: string; secretKey: string };

const syncHooks: ((reason: "sync" | "change") => void | Promise<void>)[] = [];
/** called after every successful sync / local change while unlocked (autofill index, pending saves…) */
export const onVaultChanged = (fn: (reason: "sync" | "change") => void | Promise<void>) => syncHooks.push(fn);
const lockHooks: (() => void)[] = [];
export const onLocked = (fn: () => void) => lockHooks.push(fn);
const travelHooks: (() => void | Promise<void>)[] = [];
/**
 * Travel Mode just turned on (here or on another device): the hidden vaults' items are already gone from memory and
 * the offline copy; hooks remove what else could show them (autofill index + QuickType identities, cached logos).
 */
export const onTravelModeStarted = (fn: () => void | Promise<void>) => travelHooks.push(fn);

export const currentAccount = () => state.accounts.find((a) => a.id === state.settings.currentAccountId) ?? null;
export const isUnlocked = () => !!ring && state.phase === "unlocked";
export const keyRing = () => ring;
export const session = () => sess;

// ───────────────────────────── network ─────────────────────────────

class NetworkError extends Error {}
const HEADERS_TIMEOUT_MS = 15_000;

const timedFetch: typeof fetch = async (input, init) => {
  const ctl = new AbortController();
  const timer = setTimeout(() => ctl.abort(), HEADERS_TIMEOUT_MS);
  try {
    // expo/fetch ignores the browser-only options @openpassword/core passes (credentials, cache)
    return await fetch(input, { ...init, signal: ctl.signal });
  } catch (e) {
    if (ctl.signal.aborted) throw new NetworkError(t("The server didn't respond in time."));
    throw new NetworkError(e instanceof Error ? e.message : String(e));
  } finally {
    clearTimeout(timer);
  }
};

const newApi = (baseUrl: string, token: string | null = null) =>
  new ApiClient({ baseUrl, token, fetch: timedFetch });

export function unreachable(e: unknown): boolean {
  if (e instanceof NetworkError) return true;
  if (e instanceof TypeError && /fetch|network/i.test(e.message)) return true;
  return e instanceof ApiError && (e.status === 502 || e.status === 503 || e.status === 504);
}

export function friendly(e: unknown): UserError {
  if (e instanceof UserError) return e;
  if (e instanceof SsoRequiredError) return new UserError(t("This account signs in with single sign-on, which the mobile app doesn't support yet."), "sso");
  if (e instanceof ServerProofError) return new UserError(t(e.message), "server_proof");
  if (e instanceof OfflinePasswordError) return new UserError(t("Incorrect password."), "bad_password");
  if (e instanceof ApiError && unreachable(e)) return new UserError(t("Can't reach your server ({status}). Try again later.", { status: e.status }), "network");
  if (e instanceof ApiError) return new UserError(e.message ? t(e.message) : t("Server error ({status})", { status: e.status }), e.code);
  if (e instanceof NetworkError) return new UserError(t("Can't reach your server. Check the address and your connection. ({error})", { error: e.message }), "network");
  console.warn("OpenPassword:", e);
  return new UserError(e instanceof Error ? e.message : t("Something went wrong. Try again."));
}

export function deviceName(): string {
  const os = Platform.OS === "ios" ? "iOS" : "Android";
  return `OpenPassword for ${os} – ${Device.modelName ?? Device.deviceName ?? "phone"}`;
}

// ───────────────────────────── persistence ─────────────────────────────

const copyPath = (id: string) => `${id}/offline.json`;
const localPath = (id: string) => `${id}/local.json`;

const loadLocal = async (id: string): Promise<AccountLocal> => ({ ...NO_LOCAL, ...(await readJSON<Partial<AccountLocal>>(localPath(id))) });

export async function saveLocal(patch: Partial<AccountLocal>) {
  const s = sess;
  if (!s) return;
  const local = { ...state.local, ...patch };
  set({ local });
  await writeJSON(localPath(s.accountId), local);
}

export function noteOpened(id: string) {
  if (state.local.recent[0] === id || !state.items[id]) return;
  void saveLocal({ recent: [id, ...state.local.recent.filter((x) => x !== id)].slice(0, RECENT_LIMIT) }).catch(() => {});
}

async function saveAccounts(accounts: AccountConfig[]) {
  set({ accounts });
  await writeJSON("accounts.json", accounts);
}

export async function saveSettings(patch: Partial<Settings>) {
  const settings = { ...state.settings, ...patch };
  if (!(settings.autoLockMinutes >= 0)) settings.autoLockMinutes = DEFAULT_SETTINGS.autoLockMinutes;
  if (patch.language) await chooseLanguage(patch.language);
  set({ settings });
  await writeJSON("settings.json", settings);
}

async function loadCopy(acc: AccountConfig): Promise<OfflineCopy | null> {
  const c = await readJSON<OfflineCopy>(copyPath(acc.id));
  if (!c || c.version !== OFFLINE_COPY_VERSION || c.userId !== acc.id || c.email !== acc.email) return null;
  if (!c.keyset || !c.kdf || !Array.isArray(c.vaults) || !Array.isArray(c.items)) return null;
  return c;
}

const heldRecords = (): OfflineRecords => ({ serverTime: syncAt, vaults: vaultRecords, items: Object.values(records), travelMode: state.travelMode, ...(collectionRecords ? { collections: collectionRecords } : {}) });

async function saveCopy() {
  const s = sess;
  const r = ring;
  if (!s || !r) return;
  const copy: OfflineCopy = {
    version: OFFLINE_COPY_VERSION,
    userId: s.accountId,
    email: s.email,
    kdf: s.kdf,
    keyset: s.keyset,
    user: s.profile.user,
    account: s.profile.account,
    policies: s.profile.policies,
    savedAt: Date.now(),
    ...heldRecords(),
  };
  try {
    await writeJSON(copyPath(s.accountId), copy);
    if (ring === r) copySaved = true;
  } catch (e) {
    console.warn("OpenPassword: couldn't save the offline copy", e);
    copySaved = false;
  }
}

const copyAsSync = (c: OfflineRecords): SyncResponse => ({ serverTime: c.serverTime, vaults: c.vaults, items: c.items, travelMode: c.travelMode, recoveryPublicKey: null });

// ───────────────────────────── startup ─────────────────────────────

export async function init() {
  const accounts = (await readJSON<AccountConfig[]>("accounts.json")) ?? [];
  const settings: Settings = { ...DEFAULT_SETTINGS, ...((await readJSON<Partial<Settings>>("settings.json")) ?? {}) };
  if (!accounts.some((a) => a.id === settings.currentAccountId)) settings.currentAccountId = accounts[0]?.id ?? null;
  applyLanguage(settings.language);
  set({ accounts, settings, phase: accounts.length ? "locked" : "welcome" });
}

// ───────────────────────────── sign in ─────────────────────────────

export async function signIn(input: { serverUrl: string; email: string; secretKey: string; password: string }): Promise<{ mfa: boolean }> {
  const serverUrl = normalizeServerUrl(input.serverUrl);
  if (!serverUrl) throw new UserError(t("Enter a valid server address, like https://vault.example.com (plain http only works for localhost)."));
  const email = input.email.trim().toLowerCase();
  if (!/^[^\s@]+@[^\s@]+$/.test(email)) throw new UserError(t("Enter your email address."));
  if (!isValidSecretKey(input.secretKey)) throw new UserError(t("That doesn't look like a valid Secret Key. It starts with K2- and has 7 groups."));
  if (!input.password) throw new UserError(t("Enter your account password."));
  const creds = { serverUrl, email, secretKey: formatSecretKey(input.secretKey) };
  return fullSignIn(creds, input.password);
}

async function fullSignIn(creds: Creds, password: string): Promise<{ mfa: boolean }> {
  const a = newApi(creds.serverUrl);
  try {
    const r = await login(a, { email: creds.email, secretKey: creds.secretKey, password }, deviceName());
    await finishLogin(a, r, creds, password);
    return { mfa: false };
  } catch (e) {
    if (e instanceof MfaRequiredError) {
      pendingMfa = { err: e, api: a, creds, password };
      set({ mfaPending: true, mfaDuo: !!e.methods.duo });
      return { mfa: true };
    }
    if (e instanceof ApiError && e.status === 401) throw new UserError(t("Incorrect email, Secret Key or password."), "bad_credentials");
    throw friendly(e);
  }
}

export async function completeMfa(code: string) {
  const p = pendingMfa;
  if (!p) throw new UserError(t("This sign-in attempt expired. Start again."), "mfa_expired");
  const c = code.trim();
  const isTotp = /^\d[\d\s]{5,7}$/.test(c);
  try {
    const r = await p.err.complete(isTotp ? { code: c.replace(/\s/g, "") } : { recoveryCode: c });
    pendingMfa = null;
    set({ mfaPending: false });
    await finishLogin(p.api, r, p.creds, p.password);
  } catch (e) {
    if (e instanceof ApiError && e.code === "mfa_expired") {
      pendingMfa = null;
      set({ mfaPending: false });
    }
    throw friendly(e);
  }
}

/** Duo: the address of the prompt to open in a browser. Then poll finishDuo(). */
export async function startDuo(): Promise<string> {
  const p = pendingMfa;
  if (!p) throw new UserError(t("This sign-in attempt expired. Start again."), "mfa_expired");
  try {
    const r = await p.api.duoStart(p.err.mfaToken);
    p.duoTx = r.duoTx;
    return r.url;
  } catch (e) {
    throw friendly(e);
  }
}

/** True once signed in; false while the Duo prompt isn't finished. */
export async function finishDuo(): Promise<boolean> {
  const p = pendingMfa;
  if (!p?.duoTx) throw new UserError(t("This sign-in attempt expired. Start again."), "mfa_expired");
  try {
    const r = await p.err.complete({ duo: p.duoTx });
    pendingMfa = null;
    set({ mfaPending: false });
    await finishLogin(p.api, r, p.creds, p.password);
    return true;
  } catch (e) {
    if (e instanceof ApiError && e.code === "duo_pending") return false;
    if (e instanceof ApiError && e.code === "mfa_expired") {
      pendingMfa = null;
      set({ mfaPending: false });
    }
    throw friendly(e);
  }
}

export function cancelMfa() {
  pendingMfa = null;
  set({ mfaPending: false });
}

async function finishLogin(a: ApiClient, r: LoginResult, creds: Creds, _password: string) {
  void _password; // never stored
  if (ring) clearUnlocked();
  const user = r.session.user;
  const id = user.id;
  const existing = state.accounts.find((x) => x.id === id);
  const acc: AccountConfig = {
    id,
    serverUrl: creds.serverUrl,
    email: creds.email,
    userName: user.name,
    accountName: r.session.account.name,
    avatarColor: user.avatarColor,
    biometrics: existing?.biometrics ?? false,
    addedAt: existing?.addedAt ?? Date.now(),
    lastPasswordAt: Date.now(),
  };
  await secure.set(`sk.${id}`, creds.secretKey);
  await secure.set(`tok.${id}`, r.session.token);
  await saveAccounts([...state.accounts.filter((x) => x.id !== id), acc]);
  await saveSettings({ currentAccountId: id });
  let policies: Policies | null = null;
  try {
    policies = (await a.me()).policies ?? null;
  } catch {
    policies = null;
  }
  sess = {
    accountId: id,
    serverUrl: creds.serverUrl,
    email: creds.email,
    secretKey: creds.secretKey,
    token: r.session.token,
    keyset: r.session.keyset,
    kdf: r.kdf,
    profile: { user, account: r.session.account, policies },
  };
  const local = await loadLocal(id);
  ring = new KeyRing(r.keys);
  api = a;
  records = {};
  vaultRecords = [];
  collectionRecords = undefined;
  syncAt = 0;
  copySaved = false;
  set({
    phase: "unlocked",
    items: {},
    vaults: [],
    collections: [],
    user,
    account: r.session.account,
    policies: policies ?? DEFAULT_POLICIES,
    local,
    offline: false,
    lockReason: null,
    syncError: null,
  });
  if (acc.biometrics) await storeBiometricKey(r.keys).catch(() => {});
  const res = await sync(true);
  if (res === "offline") {
    const copy = await loadCopy(acc);
    if (copy) await applyCopy(copy);
  }
  markActive();
}

// ───────────────────────────── unlock ─────────────────────────────

async function openWith(keys: UnlockedKeyset, acc: AccountConfig, copy: OfflineCopy, secretKey: string, token: string | null) {
  const local = await loadLocal(acc.id);
  ring = new KeyRing(keys);
  api = token ? newApi(acc.serverUrl, token) : null;
  sess = {
    accountId: acc.id,
    serverUrl: acc.serverUrl,
    email: acc.email,
    secretKey,
    token,
    keyset: copy.keyset,
    kdf: copy.kdf,
    profile: { user: copy.user, account: copy.account, policies: copy.policies },
  };
  await applyCopy(copy);
  set({
    phase: "unlocked",
    user: copy.user,
    account: copy.account,
    policies: copy.policies ?? DEFAULT_POLICIES,
    local,
    offline: !token,
    lockReason: null,
    syncError: null,
  });
  markActive();
}

async function applyCopy(copy: OfflineCopy) {
  const r = ring;
  if (!r) return;
  const st = await applySync(r, copyAsSync(copy), {}, true);
  const collections = await decryptCollections(r.keys.symKey, copy.collections ?? []);
  if (ring !== r) return;
  records = Object.fromEntries(copy.items.map((i) => [i.id, i]));
  vaultRecords = copy.vaults;
  collectionRecords = copy.collections;
  syncAt = copy.serverTime;
  copySaved = true;
  set({ items: st.items, vaults: st.vaults, collections, travelMode: copy.travelMode, lastSyncedAt: copy.savedAt });
}

export async function unlockWithPassword(password: string): Promise<{ mfa: boolean; offline?: boolean }> {
  const acc = currentAccount();
  if (!acc) throw new UserError(t("Sign in first."));
  if (!password) throw new UserError(t("Enter your account password."));
  const secretKey = await secure.get(`sk.${acc.id}`);
  if (!secretKey) throw new UserError(t("This device no longer has the Secret Key for this account. Sign in again."), "no_secret_key");
  const token = await secure.get(`tok.${acc.id}`);
  const copy = await loadCopy(acc);
  if (copy) {
    let keys: UnlockedKeyset | null = null;
    try {
      const { encKey } = await deriveKeys(password, secretKey, acc.email, copy.kdf.salt, copy.kdf.iterations);
      keys = await unlockKeyset(encKey, copy.keyset);
    } catch {
      keys = null; // wrong password, or it was changed on another device: ask the server
    }
    if (keys) {
      await openWith(keys, acc, copy, secretKey, token);
      if (!token) {
        // no server session: try a full sign-in in the background is not possible without two-factor UI, so
        // reconnect here when the server answers
        return reconnectWithPassword(acc, secretKey, password);
      }
      const r = await sync(false);
      if (r === "ended") return fullSignIn({ serverUrl: acc.serverUrl, email: acc.email, secretKey }, password);
      if (acc.biometrics) await storeBiometricKey(keys).catch(() => {});
      await notePasswordEntered(acc.id);
      return { mfa: false, offline: state.offline };
    }
  }
  try {
    return await fullSignIn({ serverUrl: acc.serverUrl, email: acc.email, secretKey }, password);
  } catch (e) {
    if (e instanceof UserError && e.code === "network" && copy) throw new UserError(t("Incorrect password."), "bad_password");
    if (e instanceof UserError && e.code === "network")
      throw new UserError(t("{error} This device has no offline copy of your vault yet, so OpenPassword can't unlock until it can reach the server.", { error: e.message }), "network");
    throw e;
  }
}

/** Unlocked from the offline copy without a session: sign in fully if the server answers (may ask for two-factor). */
async function reconnectWithPassword(acc: AccountConfig, secretKey: string, password: string): Promise<{ mfa: boolean; offline?: boolean }> {
  try {
    const res = await fullSignIn({ serverUrl: acc.serverUrl, email: acc.email, secretKey }, password);
    return res;
  } catch (e) {
    if (e instanceof UserError && e.code === "network") return { mfa: false, offline: true };
    throw e;
  }
}

export async function unlockWithBiometrics(): Promise<void> {
  const acc = currentAccount();
  if (!acc?.biometrics) throw new UserError(t("Biometric unlock is off for this account."));
  const days = state.settings.passwordEveryDays;
  if (days > 0 && Date.now() - (acc.lastPasswordAt ?? 0) > days * 86_400_000)
    throw new UserError(tn("For your security, enter your account password — it's been more than {count} days.", "For your security, enter your account password — it's been more than {count} days.", days), "needs_password");
  const copy = await loadCopy(acc);
  const secretKey = await secure.get(`sk.${acc.id}`);
  if (!copy || !secretKey) throw new UserError(t("Enter your password to unlock."), "needs_password");
  let raw: string | null;
  try {
    raw = await biometricStore.get(`bio.${acc.id}`, t("Unlock OpenPassword"));
  } catch (e) {
    const msg = e instanceof Error ? e.message : String(e);
    if (/cancel|in progress/i.test(msg)) throw new UserError(t("Cancelled."), "cancelled");
    // the key was invalidated (biometrics enrolment changed): turn biometric unlock off until it's set up again
    if (/no longer valid|invalidat|permanently|KeyPermanentlyInvalidated|-25293|-25300/i.test(msg)) {
      await setBiometrics(acc.id, false);
      throw new UserError(t("Biometric unlock was reset because the biometrics on this device changed. Unlock with your password."), "bio_invalidated");
    }
    throw new UserError(t("{error} Unlock with your password.", { error: msg }), "bio_failed");
  }
  if (!raw) throw new UserError(t("Enter your password to unlock."), "needs_password");
  let keys: UnlockedKeyset;
  try {
    keys = await unlockKeysetWithSymKey(fromB64(raw), copy.keyset);
  } catch {
    throw new UserError(t("Enter your password to unlock."), "needs_password");
  }
  const token = await secure.get(`tok.${acc.id}`);
  await openWith(keys, acc, copy, secretKey, token);
  if (token) void sync(false);
}

async function notePasswordEntered(accountId: string) {
  await saveAccounts(state.accounts.map((a) => (a.id === accountId ? { ...a, lastPasswordAt: Date.now() } : a)));
}

/** Checks the account password on this device (2SKD + the encrypted keyset) without a server round trip. */
export async function verifyPassword(password: string): Promise<boolean> {
  const s = sess;
  if (!s || !password) return false;
  try {
    const { encKey } = await deriveKeys(password, s.secretKey, s.email, s.kdf.salt, s.kdf.iterations);
    await unlockKeyset(encKey, s.keyset);
    await notePasswordEntered(s.accountId);
    return true;
  } catch {
    return false;
  }
}

async function storeBiometricKey(keys: UnlockedKeyset) {
  const s = sess;
  if (!s) return;
  const raw = await rawSymKey(keys);
  await biometricStore.set(`bio.${s.accountId}`, toB64(raw), t("Turn on biometric unlock"));
}

/** Turns biometric unlock on (stores the account key behind biometrics) or off (deletes it). */
export async function setBiometrics(accountId: string, on: boolean) {
  if (on) {
    if (!ring || sess?.accountId !== accountId) throw new UserError(t("Unlock this account first."));
    if (!biometricStore.available()) throw new UserError(t("Set up Face ID, Touch ID or a fingerprint on this device first."));
    await storeBiometricKey(ring.keys);
  } else {
    await biometricStore.del(`bio.${accountId}`);
  }
  await saveAccounts(state.accounts.map((a) => (a.id === accountId ? { ...a, biometrics: on } : a)));
}

// ───────────────────────────── lock / sign out ─────────────────────────────

function clearUnlocked() {
  ring = null;
  api = null;
  sess = null;
  records = {};
  vaultRecords = [];
  collectionRecords = undefined;
  syncAt = 0;
  copySaved = false;
  clearAttachmentCache();
}

export function lock(reason: string | null = null) {
  if (!ring && state.phase !== "unlocked") return;
  if (usageTimer) {
    clearTimeout(usageTimer);
    void flushUsage(); // sends what's queued with the session that's ending
  }
  clearUnlocked();
  set({
    phase: state.accounts.length ? "locked" : "welcome",
    items: {},
    vaults: [],
    collections: [],
    user: null,
    account: null,
    local: NO_LOCAL,
    offline: false,
    syncing: false,
    syncError: null,
    lockReason: reason,
  });
  for (const fn of lockHooks) fn();
}

/** Signs this device out of an account: ends the server session and deletes everything kept for it. */
export async function signOut(accountId: string) {
  const acc = state.accounts.find((a) => a.id === accountId);
  if (!acc) return;
  const token = await secure.get(`tok.${accountId}`);
  if (sess?.accountId === accountId) lock(null);
  await forgetAccountData(accountId);
  await secure.del(`sk.${accountId}`);
  const accounts = state.accounts.filter((a) => a.id !== accountId);
  await saveAccounts(accounts);
  if (state.settings.currentAccountId === accountId) await saveSettings({ currentAccountId: accounts[0]?.id ?? null });
  set({ phase: accounts.length ? (ring ? "unlocked" : "locked") : "welcome" });
  if (token) await newApi(acc.serverUrl, token).signout().catch(() => {});
}

const forgetHooks: ((accountId: string) => Promise<void>)[] = [];
export const onForgetAccount = (fn: (accountId: string) => Promise<void>) => forgetHooks.push(fn);

async function forgetAccountData(accountId: string) {
  await secure.del(`tok.${accountId}`);
  await biometricStore.del(`bio.${accountId}`);
  removePath(copyPath(accountId));
  removeDir(accountId);
  for (const fn of forgetHooks) await fn(accountId).catch(() => {});
}

/**
 * The server rejected the session (401). A `session_revoked` error says why (SessionEndReason) and whether the device
 * must delete what it keeps (`wipe`: removed from the account, Secret Key replaced…). Either way the offline copy, the
 * server token, the biometric unlock key and the autofill index go; when the device was removed or the Secret Key
 * changed, the stored Secret Key goes too, so the next sign-in is a full one (with the new Emergency Kit).
 */
async function sessionEnded(e?: unknown) {
  const id = sess?.accountId;
  if (!id) return;
  const info = e instanceof ApiError && e.code === "session_revoked" ? (e.data as { reason?: SessionEndReason; wipe?: boolean } | undefined) : undefined;
  const reason = info?.reason;
  const full = !!info?.wipe || reason === "device_removed" || reason === "secret_key_changed" || reason === "recovered";
  lock(
    info && e instanceof ApiError && e.message
      ? t(e.message)
      : t("Your session ended (this device may have been removed). Enter your password to sign in again."),
  );
  await forgetAccountData(id);
  if (full) await secure.del(`sk.${id}`);
  await saveAccounts(state.accounts.map((a) => (a.id === id ? { ...a, biometrics: false } : a)));
}

export async function switchAccount(id: string) {
  if (sess?.accountId === id) return;
  lock(null);
  await saveSettings({ currentAccountId: id });
}

// ───────────────────────────── sync ─────────────────────────────

export type SyncResult = "ok" | "offline" | "ended" | "error" | "skipped";
let syncing: Promise<SyncResult> | null = null;

export function sync(full = false): Promise<SyncResult> {
  const r = ring;
  if (!r) return Promise.resolve("skipped");
  if (!api) return probe();
  // a full sync asked for during a delta (e.g. Travel Mode just turned off) runs right after it, never instead of it
  if (syncing) return full && !syncingFull ? syncing.then(() => sync(true)) : syncing;
  const a = api;
  set({ syncing: true });
  syncingFull = full;
  let again = false;
  syncing = (async (): Promise<SyncResult> => {
    try {
      const previousVaults = new Set(state.vaults.map((v) => v.id));
      const wasTraveling = state.travelMode;
      const resp = await a.sync(full ? undefined : syncAt || undefined);
      if (ring !== r) return "skipped";
      const res = await applySync(r, resp, state.items, full);
      const newCollections = resp.collections && JSON.stringify(resp.collections) !== JSON.stringify(collectionRecords ?? []) ? await decryptCollections(r.keys.symKey, resp.collections) : null;
      if (ring !== r) return "skipped";
      const prev = heldRecords();
      const next = mergeSyncRecords(prev, resp, full);
      const changed = syncChangesRecords(prev, resp, full);
      records = Object.fromEntries(next.items.map((i) => [i.id, i]));
      vaultRecords = next.vaults;
      collectionRecords = next.collections;
      syncAt = next.serverTime;
      set({ items: res.items, vaults: res.vaults, ...(newCollections ? { collections: newCollections } : {}), travelMode: next.travelMode, lastSyncedAt: Date.now(), syncError: null, offline: false });
      if (changed || !copySaved) await saveCopy();
      if (next.travelMode && !wasTraveling) {
        // even an id says that something isn't here
        await saveLocal({ recent: state.local.recent.filter((id) => state.items[id]), watchItems: state.local.watchItems.filter((id) => state.items[id]), ...(res.vaults.some((v) => v.id === state.local.defaultVault) ? {} : { defaultVault: undefined }) }).catch(() => {});
      }
      if (next.travelMode && !wasTraveling) for (const fn of travelHooks) await Promise.resolve(fn()).catch((e) => console.warn("OpenPassword: travel hook failed", e));
      for (const fn of syncHooks) await Promise.resolve(fn("sync")).catch((e) => console.warn("OpenPassword: hook failed", e));
      // a vault I didn't have before (Travel Mode off, a new share…): a delta has none of its older items
      if (!full && res.vaults.some((v) => !previousVaults.has(v.id))) again = true;
      return "ok";
    } catch (e) {
      if (e instanceof ApiError && e.status === 401) {
        if (api !== a) return "skipped";
        await sessionEnded(e);
        return "ended";
      }
      if (ring !== r) return "skipped";
      if (unreachable(e)) {
        set({ offline: true });
        return "offline";
      }
      set({ syncError: friendly(e).message });
      return "error";
    }
  })().finally(() => {
    syncing = null;
    syncingFull = false;
    set({ syncing: false });
  });
  return syncing.then((res) => (again ? sync(true) : res));
}
let syncingFull = false;

/** Offline without a session: is the server back? (then the person unlocks again with the password to reconnect) */
async function probe(): Promise<SyncResult> {
  const s = sess;
  if (!s) return "skipped";
  try {
    const res = await timedFetch(`${s.serverUrl}/api/health`, {});
    if (res.status < 500) set({ syncError: t("Your server is reachable again. Lock and unlock with your password to reconnect.") });
  } catch {
    /* still offline */
  }
  return "offline";
}

/** Before a change: refuse clearly when offline (nothing is queued). */
async function ensureOnline() {
  if (!state.offline) return;
  await sync(false);
  if (state.offline) throw new UserError(t("You're offline: OpenPassword can't reach your server, so it can't save changes. Nothing was saved."), "offline");
}

// ───────────────────────────── collections ─────────────────────────────

/** The collection this device shows (null: every vault). */
export const shownCollection = (s: Pick<VaultState, "collections" | "local"> = state): Collection | null => s.collections.find((c) => c.id === s.local.collection) ?? null;

/** What the lists show: everything, or only what's in the chosen collection's vaults. */
export function shownVaults(s: Pick<VaultState, "vaults" | "collections" | "local">): Vault[] {
  const c = shownCollection(s);
  return c ? s.vaults.filter((v) => collectionIncludes(c, v.id)) : s.vaults;
}
export function shownItems(items: Record<string, Item>, collection: Collection | null): Item[] {
  const all = Object.values(items);
  return collection ? all.filter((i) => collectionIncludes(collection, i.vaultId)) : all;
}

export const showCollection = (id: string | null) => saveLocal({ collection: id ?? undefined });

function setCollectionRecords(next: CollectionRecord[], collections: Collection[]) {
  collectionRecords = next;
  set({ collections: collections.sort((a, b) => a.order - b.order || a.name.localeCompare(b.name)) });
  copySaved = false;
  void saveCopy();
}

/** Runs a change to my collections, which only the server can keep. */
async function onServer<T>(fn: (a: ApiClient, r: KeyRing) => Promise<T>): Promise<T> {
  await ensureOnline();
  const a = api;
  const r = ring;
  if (!a || !r) throw new UserError(t("OpenPassword is locked."), "locked");
  try {
    return await fn(a, r);
  } catch (e) {
    if (e instanceof ApiError && e.status === 401 && api === a) {
      await sessionEnded(e);
      throw new UserError(t("Your session ended. Sign in again. Nothing was saved."), "locked");
    }
    if (e instanceof ApiError && e.status === 409) {
      await sync(false);
      throw new UserError(t("This collection was changed on another device. Close and try again."), "conflict");
    }
    if (unreachable(e)) set({ offline: true });
    throw friendly(e);
  }
}

/** Creates (no id) or updates a collection, encrypted with my account key. */
export const saveCollection = (c: CollectionData & { id?: string; version?: number }): Promise<Collection> =>
  onServer(async (a, r) => {
    const id = c.id ?? newId();
    const order = c.id ? c.order : Math.max(0, ...state.collections.map((x) => x.order + 1));
    const rec = await a.putCollection(id, { enc: await encryptCollection(r.keys.symKey, { ...c, id, order }), baseVersion: c.version ?? 0 });
    const saved: Collection = { ...c, id, order, version: rec.version };
    if (ring === r) setCollectionRecords([...(collectionRecords ?? []).filter((x) => x.id !== id), rec], [...state.collections.filter((x) => x.id !== id), saved]);
    return saved;
  });

export const deleteCollection = (id: string): Promise<void> =>
  onServer(async (a, r) => {
    await a.deleteCollection(id);
    if (ring !== r) return;
    setCollectionRecords((collectionRecords ?? []).filter((x) => x.id !== id), state.collections.filter((x) => x.id !== id));
    if (state.local.collection === id) await showCollection(null);
  });

// ───────────────────────────── items ─────────────────────────────

/** Where new items go: the vault chosen in Settings, the Personal vault, or (guests have none) the first I can create items in. */
export function defaultVault(): Vault | null {
  const creatable = creatableVaults();
  const chosen = creatable.find((v) => v.id === state.local.defaultVault);
  return chosen ?? creatable.find((v) => v.type === "personal") ?? creatable[0] ?? null;
}

/** My permission in a vault (docs/vault-permissions.md; older servers: from the legacy `permission` level). */
export const can = (vaultId: string | undefined, name: VaultPermissionName): boolean => vaultCan(state.vaults.find((v) => v.id === vaultId), name);

/** Vaults new items can be saved to (Create items). */
export const creatableVaults = (): Vault[] => state.vaults.filter((v) => vaultCan(v, "create_items"));

export const canEdit = (vaultId: string) => !state.offline && can(vaultId, "edit_items");

/** Share links need Copy and share items + View and copy passwords, not a guest, and the account's sharing policy. */
export const canShare = (vaultId: string) =>
  !state.offline && state.policies.allowItemSharing && state.user?.role !== "guest" && can(vaultId, "copy_and_share_items") && can(vaultId, "view_and_copy_passwords");

// ───────────────────────────── item usage reporting ─────────────────────────────

let usageQueue: ItemUsageReport[] = [];
let usageTimer: ReturnType<typeof setTimeout> | null = null;

/**
 * Item usage for the account's reports (policies.itemUsageReporting): item and vault ids, the action and the kind of
 * field only — never values or titles. Batched (≤ 200 per request); dropped when offline or locked.
 */
export function reportUsage(item: { id: string; vaultId: string }, action: ItemUsageAction, field?: ItemUsageField, at = Date.now()) {
  if (!state.policies.itemUsageReporting || !api) return;
  usageQueue.push({ itemId: item.id, vaultId: item.vaultId, action, ...(field ? { field } : {}), at });
  usageTimer ??= setTimeout(() => void flushUsage(), 3000);
}

async function flushUsage() {
  usageTimer = null;
  const a = api;
  const batch = usageQueue.splice(0, 200);
  if (!a || !batch.length) return;
  try {
    await a.reportItemUsage(batch);
  } catch {
    /* best effort */
  }
  if (usageQueue.length) usageTimer = setTimeout(() => void flushUsage(), 1000);
}

async function putItem(item: Item): Promise<Item> {
  await ensureOnline();
  const a = api;
  const r = ring;
  const key = r?.vaultKeys.get(item.vaultId);
  if (!a || !r || !key) throw new UserError(t("OpenPassword is locked."), "locked");
  const { enc, state: st, trashedAt } = await encryptItem(key, item);
  let rec: ItemRecord;
  try {
    // fileIds: the attachments this item uses (current version + history), so the server deletes them with it
    rec = await a.putItem(item.id, { vaultId: item.vaultId, enc, state: st, trashedAt, baseVersion: item.version, fileIds: itemFileIds(item) });
  } catch (e) {
    if (e instanceof ApiError && e.status === 401 && api === a) {
      await sessionEnded(e);
      throw new UserError(t("Your session ended. Sign in again. Nothing was saved."), "locked");
    }
    if (unreachable(e)) {
      set({ offline: true });
      throw new UserError(t("You're offline: nothing was saved."), "offline");
    }
    throw e;
  }
  const saved = { ...item, version: rec.version };
  if (ring !== r) return saved;
  records = { ...records, [item.id]: rec };
  set({ items: { ...state.items, [item.id]: saved } });
  copySaved = false;
  void saveCopy();
  for (const fn of syncHooks) void Promise.resolve(fn("change")).catch(() => {});
  return saved;
}

export async function createItem(item: Item): Promise<Item> {
  try {
    const now = Date.now();
    return await putItem({ ...item, version: 0, createdAt: item.createdAt || now, updatedAt: now, createdBy: state.user?.id, updatedBy: state.user?.id });
  } catch (e) {
    throw friendly(e);
  }
}

/** Saves a change, keeping the previous state in the item's history; retries on a version conflict. */
export async function updateItem(id: string, mutate: (current: Item) => Item, opts: { history?: boolean } = {}): Promise<Item> {
  for (let attempt = 0; ; attempt++) {
    const cur = state.items[id];
    if (!cur) throw new UserError(t("That item no longer exists."));
    try {
      const next = mutate(structuredClone(cur));
      return await putItem(opts.history === false ? { ...next, updatedAt: Date.now() } : withHistory(cur, next, state.user?.id));
    } catch (e) {
      if (e instanceof ApiError && e.status === 409 && attempt < 2) {
        await sync(false);
        continue;
      }
      throw friendly(e);
    }
  }
}

export const toggleFavorite = (id: string) => updateItem(id, (i) => ({ ...i, favorite: !i.favorite }), { history: false });
export const archiveItem = (id: string) => updateItem(id, (i) => ({ ...i, archivedAt: Date.now() }), { history: false });
export const unarchiveItem = (id: string) => updateItem(id, (i) => ({ ...i, archivedAt: null }), { history: false });
export const trashItem = (id: string) => updateItem(id, (i) => ({ ...i, trashedAt: Date.now() }), { history: false });
export const restoreItem = (id: string) => updateItem(id, (i) => ({ ...i, trashedAt: null, archivedAt: null }), { history: false });

export async function deleteItemForever(id: string) {
  await ensureOnline();
  if (!api) throw new UserError(t("OpenPassword is locked."));
  try {
    await api.deleteItem(id);
  } catch (e) {
    throw friendly(e);
  }
  const { [id]: _gone, ...rest } = state.items;
  void _gone;
  const { [id]: _rec, ...restRecords } = records;
  void _rec;
  records = restRecords;
  set({ items: rest });
  void saveCopy();
  for (const fn of syncHooks) void Promise.resolve(fn("change")).catch(() => {});
}

// ───────────────────────────── attachments ─────────────────────────────

const attachmentDir = () => new Directory(Paths.cache, "opw-attachments");

/** Encrypts a picked file with the vault key and uploads it. */
export async function uploadAttachment(vaultId: string, uri: string, name: string, mime: string, itemId?: string): Promise<FileRef> {
  await ensureOnline();
  const key = ring?.vaultKeys.get(vaultId);
  if (!api || !key) throw new UserError(t("OpenPassword is locked."));
  const bytes = new Uint8Array(await new File(uri).bytes());
  if (bytes.length > 50 * 1024 * 1024) throw new UserError(t("Files can be up to 50 MB."));
  try {
    // itemId: the server links the file to its item, so it's deleted with it
    const { id, storage } = await api.uploadFile(vaultId, await encryptFile(key, bytes), itemId);
    if (storage) storageListeners.forEach((fn) => fn(storage));
    return { fileId: id, name, size: bytes.length, mime: mime || "application/octet-stream", sha256: await fileDigest(bytes) };
  } catch (e) {
    throw uploadError(e, bytes.length);
  }
}

export function formatBytes(n: number): string {
  const MB = 1024 * 1024;
  if (n < 1024) return `${n} B`;
  if (n < MB) return `${(n / 1024).toFixed(0)} KB`;
  if (n < 1024 * MB) return `${(n / MB).toFixed(n < 10 * MB ? 1 : 0)} MB`;
  return `${(n / 1024 / MB).toFixed(1)} GB`;
}

/** 413: the account's attachment storage is full (quota_exceeded), or a proxy in front of the server refused the size. */
function uploadError(e: unknown, size: number): UserError {
  if (e instanceof ApiError && e.status === 413) {
    const s = (e.data as { storage?: StorageUsage } | undefined)?.storage;
    if (e.code === "quota_exceeded") {
      if (s?.limit != null) storageListeners.forEach((fn) => fn(s));
      const left = s?.limit != null ? Math.max(0, s.limit - s.used) : null;
      return new UserError(
        left !== null && s?.limit != null
          ? t("Not enough attachment storage. This file needs {size}, but your account only has {left} left of its {limit}. Delete attachments you no longer need, or ask your administrator for more space.", { size: formatBytes(size), left: formatBytes(left), limit: formatBytes(s.limit) })
          : t("Not enough attachment storage. Delete attachments you no longer need, or ask your administrator for more space."),
        "quota_exceeded",
      );
    }
    return new UserError(t("This file ({size}) is larger than your server accepts.", { size: formatBytes(size) }), "too_large");
  }
  return friendly(e);
}

const storageListeners = new Set<(s: StorageUsage) => void>();

/** The account's attachment storage (used / limit); null when offline or the server doesn't say. */
export async function attachmentStorage(): Promise<StorageUsage | null> {
  if (!api || state.offline) return null;
  try {
    return await api.storage();
  } catch {
    return null;
  }
}

/** Called with fresh storage usage after an upload or a quota refusal. */
export function onStorageChange(fn: (s: StorageUsage) => void): () => void {
  storageListeners.add(fn);
  return () => storageListeners.delete(fn);
}

/**
 * Downloads and decrypts an attachment into a temporary file (for preview / share). Temporary files are deleted
 * when OpenPassword locks.
 */
export async function downloadAttachment(vaultId: string, ref: FileRef): Promise<File> {
  const key = ring?.vaultKeys.get(vaultId);
  if (!api || !key) throw new UserError(state.offline ? t("Attachments need a connection to your server.") : t("OpenPassword is locked."));
  let bytes: Uint8Array<ArrayBuffer>;
  try {
    bytes = await decryptFile(key, await api.downloadFile(ref.fileId), ref);
  } catch (e) {
    throw friendly(e);
  }
  const dir = new Directory(attachmentDir(), newId());
  dir.create({ intermediates: true });
  const safe = ref.name.replace(/[/\\:*?"<>|]/g, "_") || "attachment";
  const f = new File(dir, safe);
  f.create();
  await f.write(bytes);
  return f;
}

/** Deletes an uploaded attachment no saved item uses (the editor was cancelled, or the file removed before saving). */
export async function discardAttachment(fileId: string) {
  try {
    await api?.deleteFile(fileId);
  } catch {
    /* already gone, or offline: the server removes files no item links to */
  }
}

function clearAttachmentCache() {
  try {
    const d = attachmentDir();
    if (d.exists) d.delete();
  } catch {
    /* nothing cached */
  }
}

// ───────────────────────────── sharing, travel mode ─────────────────────────────

export async function createShareLink(item: Item, o: { expiresInDays: number; oneTime: boolean; emails: string[] }): Promise<string> {
  await ensureOnline();
  if (!api || !sess) throw new UserError(t("OpenPassword is locked."));
  if (!state.policies.allowItemSharing) throw new UserError(t("Your account doesn't allow sharing items."));
  if (!canShare(item.vaultId)) throw new UserError(t("This vault doesn't let you share its items."));
  const days = Math.min(o.expiresInDays, state.policies.maxShareDays || 30);
  // one secret in the link's fragment gives the share id, its retrieval token and the key (see deriveShareSecret)
  const share = await createShareSecret();
  const snapshot = {
    title: item.title,
    category: item.category,
    sections: item.sections.map((s) => ({ ...s, fields: s.fields.filter((f) => f.type !== "file" && f.type !== "reference" && f.type !== "passkey") })),
    websites: item.websites,
    notes: item.notes,
  };
  const { id } = share;
  const expiresAt = Date.now() + days * 86_400_000;
  try {
    await api.createShare({ id, vaultId: item.vaultId, itemId: item.id, enc: await encryptJSON(share.key, snapshot, `share:${id}`), expiresAt, oneTime: o.oneTime, emails: o.emails, tokenHash: share.tokenHash });
  } catch (e) {
    throw friendly(e);
  }
  const meta: ShareMeta = { id, createdAt: Date.now(), expiresAt, oneTime: o.oneTime, key: share.secret, emails: o.emails, v: 2 };
  await updateItem(item.id, (cur) => ({ ...cur, shares: addShare(cur.shares, meta) }), { history: false });
  reportUsage(item, "share");
  return shareUrl(meta);
}

/** Format 2 (retrieval token): /share#{secret}; older links (format 1): /share/{id}#{key}. */
export const shareUrl = (m: Pick<ShareMeta, "id" | "key" | "v">) => (m.v === 2 ? `${sess?.serverUrl ?? ""}/share#${m.key}` : `${sess?.serverUrl ?? ""}/share/${m.id}#${m.key}`);

export async function revokeShareLink(item: Item, shareId: string) {
  await ensureOnline();
  if (!api) throw new UserError(t("OpenPassword is locked."));
  try {
    await api.revokeShare(shareId);
  } catch (e) {
    throw friendly(e);
  }
  await updateItem(item.id, (cur) => ({ ...cur, shares: endShares(cur.shares, [shareId]) }), { history: false });
}

/** What the server knows of the links I made (views, revoked), by id; null when offline or it doesn't answer. */
export async function shareStates(): Promise<Map<string, ShareState> | null> {
  if (!api || state.offline) return null;
  try {
    return new Map((await api.myShares()).map((s) => [s.id, s]));
  } catch {
    return null;
  }
}

/**
 * Travel Mode. Turning it off needs the account password again (research P1-17: a biometric unlock or a
 * borrowed unlocked phone must not be enough to bring the hidden vaults back). The server checks it too: the
 * request carries a fresh SRP proof made from the password (and the two-factor code when two-factor is on).
 */
export async function setTravelMode(on: boolean, password?: string, otp?: string) {
  if (!on && !(await verifyPassword(password ?? ""))) throw new UserError(t("Enter your account password to turn off Travel Mode."), "bad_password");
  await ensureOnline();
  if (!api) throw new UserError(t("OpenPassword is locked."));
  try {
    const fresh =
      on || !sess ? {} : { proof: (await srpAuthenticate(api, { email: sess.email, secretKey: sess.secretKey, password: password ?? "" })).proof, ...(otp ? { otp: otp.replace(/\s/g, "") } : {}) };
    await api.updateMe({ travelMode: on, ...fresh });
  } catch (e) {
    throw friendly(e);
  }
  if (sess) sess.profile.user = { ...sess.profile.user, travelMode: on };
  set({ user: state.user ? { ...state.user, travelMode: on } : null });
  await sync(true);
}

export async function setVaultTravelSafe(vaultId: string, travelSafe: boolean) {
  await ensureOnline();
  if (!api) throw new UserError(t("OpenPassword is locked."));
  try {
    await api.updateVault(vaultId, { travelSafe });
  } catch (e) {
    throw friendly(e);
  }
  await sync(true);
}

export async function breaches() {
  if (!api) return [];
  try {
    return await api.breaches();
  } catch {
    return [];
  }
}

// ───────────────────────────── activity / auto-lock ─────────────────────────────

let lastActive = Date.now();
let backgroundAt: number | null = null;
export const markActive = () => {
  lastActive = Date.now();
};

/** Effective auto-lock minutes: the local setting capped by the account policy. 0 = never. */
export function autoLockMinutes(): number {
  const mine = state.settings.autoLockMinutes;
  const policy = state.policies?.autoLockMinutes || 0;
  if (!policy) return mine;
  return mine === 0 ? policy : Math.min(mine, policy);
}

function checkIdle() {
  if (!ring) return;
  const m = autoLockMinutes();
  if (m > 0 && Date.now() - lastActive > m * 60_000) lock(t("Locked after inactivity."));
}

setInterval(checkIdle, 15_000);

AppState.addEventListener("change", (s) => {
  if (s === "background") {
    backgroundAt = Date.now();
    if (ring && state.settings.lockOnBackground) lock(null);
    return;
  }
  if (s === "active") {
    const away = backgroundAt ? Date.now() - backgroundAt : 0;
    backgroundAt = null;
    const m = autoLockMinutes();
    if (ring && m > 0 && Date.now() - lastActive > m * 60_000) {
      lock(t("Locked after inactivity."));
      return;
    }
    if (ring && away > 0) {
      markActive();
      void sync(false);
    }
  }
});

export const _internal = { get api() { return api; } };
