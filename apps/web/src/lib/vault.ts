"use client";
import { create } from "zustand";
import {
  PasskeyMfaRequiredError,
  PasskeyPrfError,
  passkeyLogin,
  type PasskeyLoginResult,
  ApiError,
  CredentialsChangedError,
  addShare,
  endShares,
  DEFAULT_POLICIES,
  KeyRing,
  MfaRequiredError,
  OFFLINE_COPY_VERSION,
  OfflinePasswordError,
  RECOVERY_AAD,
  ServerProofError,
  SsoRequiredError,
  addRecoveryWraps,
  applySync,
  createAccountMaterial,
  createSharedKeypair,
  createShareSecret,
  decryptFile,
  decryptItem,
  decryptJSON,
  deriveKeys,
  encryptFile,
  fileDigest,
  encryptItem,
  encryptJSON,
  formatSecretKey,
  generateSecretKey,
  groupAad,
  importPublicKey,
  pinSubject,
  AttachmentIntegrityError,
  KeyChangedError,
  isValidSecretKey,
  login,
  mergeSyncRecords,
  newId,
  newItem,
  newVaultRecord,
  newWebsite,
  passwordMaterial,
  rawSymKey,
  renameTagInItem,
  rewrapSymKey,
  srpAuthenticate,
  syncChangesRecords,
  unlockKeyset,
  unlockKeysetWithSymKey,
  unlockOfflineCopy,
  vaultAad,
  wrapRaw,
  wrapVaultKey,
  fromLegacyPermission,
  legacyPermission,
  vaultCan,
  dropEntry,
  itemState,
  missingPermission,
  permissionsForSave,
  queueChange,
  replayOutbox,
  settleEntry,
  type OutboxBase,
  type OutboxEntry,
  type OutboxIO,
  type ReplayOutcome,
  type AccountInfo,
  type AccountType,
  type AuthMethod,
  type DeviceInfo,
  type FileRef,
  type Item,
  type ItemRecord,
  type EncBlob,
  type Keyset,
  type LoginResult,
  type MfaMethods,
  type RequestOptionsJSON,
  type SecondFactor,
  type SessionInfo,
  type MemberInfo,
  type OfflineCopy,
  type OfflineRecords,
  type Policies,
  type PublicKeyJwk,
  type ShareMeta,
  type UnlockedKeyset,
  type UserInfo,
  type Vault,
  type VaultAttrs,
  type VaultPermission,
  type VaultRecord,
  type VaultType,
} from "@openpassword/core";
import { api, deviceName } from "./client";
import { WebAuthnUserError, getPasskey } from "./webauthn";
import { afterSync, clearVaultModel, fileIdsFor, flushUsage, reportUsage } from "./vault-model";
import { forgetAccountPrefs, forgetGoneItems } from "./account-prefs";
import { forgetDesktopAccount, forgetDesktopUnlock, startDesktop } from "./desktop";
import { deleteAllCopies, deleteCopy, deleteOutbox, loadCopy, loadOutbox, saveCopy, updateOutbox } from "./offline-store";
import { setPrefs, usePrefs } from "./prefs";
import { keyTrust, trustedPublicKey } from "./key-trust";
import { navigate } from "./router";
import { toast } from "@/components/ui/toast";
import { msg, t, tn } from "@openpassword/core";

export interface KnownAccount {
  email: string;
  /** empty for SSO accounts */
  secretKey: string;
  userId: string;
  accountId: string;
  name: string;
  accountName: string;
  accountType: AccountType;
  avatarColor: string;
  lastUsed: number;
  authMethod?: AuthMethod;
  /** credential stamp from the last sign-in (tells srpStart which sign-in details this device has) */
  stamp?: string;
}

export type Phase = "boot" | "signedOut" | "locked" | "unlocked";

interface VaultState {
  phase: Phase;
  known: KnownAccount[];
  activeEmail: string | null;
  me: UserInfo | null;
  account: AccountInfo | null;
  policies: Policies;
  keys: UnlockedKeyset | null;
  ring: KeyRing | null;
  /** kept for compatibility: the ring's vault keys */
  vaultKeys: Map<string, CryptoKey>;
  vaults: Vault[];
  items: Record<string, Item>;
  syncAt: number;
  syncing: boolean;
  syncError: string | null;
  lastSyncedAt: number | null;
  travelMode: boolean;
  mfaSetupRequired: boolean;
  recoveryPublicKey: PublicKeyJwk | null;
  sso: { enabled: boolean; buttonLabel: string };
  /** SSO: other devices waiting for this one to approve them */
  pendingDevices: DeviceInfo[];
  /**
   * the server can't be reached: showing the last synced data (possibly this device's offline copy). Item changes are
   * kept on this device and synced later when `offlineEdits`; otherwise it's read-only.
   */
  offline: boolean;
  /** this session can keep changes on the device while offline (it keeps an offline copy: offline access on, not SSO) */
  offlineEdits: boolean;
  /** items with a change made offline that the server doesn't have yet ("Waiting to sync"), by id */
  unsynced: Record<string, true>;
  /** why this device was signed out or locked (shown on the sign-in and lock screens) */
  notice: string | null;
}

const EMPTY = {
  me: null,
  account: null,
  policies: DEFAULT_POLICIES,
  keys: null,
  ring: null,
  vaultKeys: new Map<string, CryptoKey>(),
  vaults: [] as Vault[],
  items: {} as Record<string, Item>,
  syncAt: 0,
  syncing: false,
  syncError: null,
  lastSyncedAt: null,
  travelMode: false,
  mfaSetupRequired: false,
  recoveryPublicKey: null,
  sso: { enabled: false, buttonLabel: msg("Sign in with SSO") },
  pendingDevices: [] as DeviceInfo[],
  offline: false,
  offlineEdits: false,
  unsynced: {} as Record<string, true>,
};

export const useVault = create<VaultState>(() => ({ phase: "boot", known: [], activeEmail: null, notice: null, ...EMPTY }));
const get = useVault.getState;
const set = useVault.setState;

export const getRing = () => get().ring;

// ───────────────────────────── device-remembered accounts ─────────────────────────────

const ACCOUNTS_KEY = "opw.accounts";

function loadKnown(): KnownAccount[] {
  try {
    return JSON.parse(localStorage.getItem(ACCOUNTS_KEY) || "[]");
  } catch {
    return [];
  }
}

function saveKnown(list: KnownAccount[]) {
  try {
    localStorage.setItem(ACCOUNTS_KEY, JSON.stringify(list));
  } catch {
    /* ignore */
  }
  set({ known: list });
}

export function remember(a: KnownAccount) {
  saveKnown([a, ...get().known.filter((k) => k.email !== a.email)]);
}

export function forgetAccount(email: string) {
  const userId = get().known.find((k) => k.email === email)?.userId;
  dropCopy(userId, { outbox: true }); // changes not synced yet go too (signing out warns about them)
  forgetDesktopAccount(userId);
  forgetAccountPrefs(userId);
  const list = get().known.filter((k) => k.email !== email);
  saveKnown(list);
  forgetDevice(email);
  if (get().activeEmail === email) set({ activeEmail: list[0]?.email ?? null, phase: list.length ? "locked" : "signedOut" });
}

export function boot() {
  const known = loadKnown().sort((a, b) => b.lastUsed - a.lastUsed);
  set({ known, activeEmail: known[0]?.email ?? null, phase: known.length ? "locked" : "signedOut" });
  startDesktop(); // desktop app only
}

export function chooseAccount(email: string | null) {
  lockLocal();
  set({ activeEmail: email, phase: email ? "locked" : "signedOut" });
}

export const activeKnown = () => get().known.find((k) => k.email === get().activeEmail) ?? null;

// ───────────────────────────── errors ─────────────────────────────

export class FriendlyError extends Error {}

/** The Duo prompt isn't finished yet: try the same answer again in a moment. */
export class DuoPending extends FriendlyError {}

/**
 * Sign-in needs a second factor. Call `submit` with an app code, a two-factor recovery code or a security key's
 * response (get the WebAuthn options with `securityKeyOptions`).
 */
export class NeedsMfa extends FriendlyError {
  submit: (c: SecondFactor) => Promise<void>;
  methods: MfaMethods;
  securityKeyOptions: () => Promise<RequestOptionsJSON>;
  /** when `methods.duo`: the address of the Duo prompt and the handle to submit */
  duoStart: () => Promise<{ url: string; duoTx: string }>;
  constructor(
    submit: NeedsMfa["submit"],
    methods: MfaMethods = { totp: true, securityKeys: 0 },
    securityKeyOptions: NeedsMfa["securityKeyOptions"] = () => Promise.reject(new FriendlyError(t("No security keys"))),
    duoStart: NeedsMfa["duoStart"] = () => Promise.reject(new FriendlyError(t("Duo isn't set up"))),
  ) {
    super(methods.duo ? t("Confirm with Duo") : methods.totp || !methods.securityKeys ? t("Enter the code from your authenticator app") : t("Use your security key"));
    this.duoStart = duoStart;
    this.submit = submit;
    this.methods = methods;
    this.securityKeyOptions = securityKeyOptions;
  }
}

/**
 * The sign-in details saved on this device are out of date (new Secret Key, account recovered) or the device was removed:
 * what it kept for the account is gone; sign in again (email prefilled).
 */
export class SignInAgain extends FriendlyError {
  email: string;
  constructor(email: string, message: string) {
    super(message);
    this.email = email;
  }
}

/** Sign-up: the email confirmation expired or is missing; confirm the address again. */
export class EmailUnverifiedError extends FriendlyError {}

/** The account signs in with single sign-on. */
export class NeedsSso extends FriendlyError {
  email: string;
  constructor(email: string) {
    super(t("This account signs in with single sign-on."));
    this.email = email;
  }
}

/** The server didn't answer (network down, server stopped, or a proxy in front of it reporting its backend down). */
export class ServerUnreachable extends FriendlyError {}

function isUnreachable(e: unknown): boolean {
  if (e instanceof TypeError) return true; // fetch failed
  if (e instanceof DOMException && (e.name === "TimeoutError" || e.name === "AbortError")) return true;
  return e instanceof ApiError && (e.status === 502 || e.status === 503 || e.status === 504);
}

function friendly(e: unknown): never {
  if (e instanceof FriendlyError) throw e;
  if (e instanceof AttachmentIntegrityError || e instanceof KeyChangedError) throw new FriendlyError(e.message);
  if (e instanceof ServerProofError) throw new FriendlyError(e.message);
  if (isUnreachable(e)) throw new ServerUnreachable(t("Can't reach the server. Check your connection and try again."));
  if (e instanceof ApiError) {
    if (e.code === "duo_pending") throw new DuoPending(e.message);
    if (e.status === 401 && (e.code === "bad_credentials" || e.code === "unauthorized")) throw new FriendlyError(t("Incorrect password, Secret Key or email address."));
    throw new FriendlyError(e.message);
  }
  if (e instanceof TypeError) throw new FriendlyError(t("Can't reach the server. Check your connection and try again."));
  console.error(e);
  throw new FriendlyError(t("Something went wrong. Try again."));
}

// ───────────────────────────── sign in / unlock / lock ─────────────────────────────

function knownFrom(r: LoginResult["session"], email: string, secretKey: string): KnownAccount {
  return {
    email,
    secretKey,
    userId: r.user.id,
    accountId: r.account.id,
    name: r.user.name,
    accountName: r.account.name,
    accountType: r.account.type,
    avatarColor: r.user.avatarColor,
    lastUsed: Date.now(),
    authMethod: r.user.authMethod,
    ...(r.credentialStamp ? { stamp: r.credentialStamp } : {}),
  };
}

/**
 * Signed in by other means than the password form (recovery with a recovery code): remember the account with its new
 * Secret Key and open it. Anything this device kept from before (offline copy, desktop unlock) is dropped first.
 */
export async function enterSignedIn(session: SessionInfo, email: string, secretKey: string, keys: UnlockedKeyset, kdf: { salt: string; iterations: number }) {
  if (get().known.some((k) => k.email === email)) forgetAccount(email);
  remember(knownFrom(session, email, secretKey));
  set({ activeEmail: email, notice: null });
  await afterUnlock(session.user, session.account, keys, { kdf, keyset: session.keyset });
}

/** Shows `message` on the sign-in/lock screen after this device dropped what it kept for an account. */
export const setNotice = (message: string | null) => set({ notice: message });

/**
 * The server says this device's details are out of date or the device was removed: delete what it keeps for the
 * account (offline copy, Secret Key, device key, desktop unlock) and show why on the sign-in screen.
 */
function forgetStaleAccount(email: string, message: string): SignInAgain {
  forgetAccount(email);
  set({ notice: message });
  return new SignInAgain(email, message);
}

/** A session ended on purpose (`session_revoked`): forget the account when that's what the server asks. */
function handleRevoked(e: ApiError, email: string | null): boolean {
  if (e.code !== "session_revoked" || !email) return false;
  const d = (e.data ?? {}) as { reason?: string; wipe?: boolean };
  if (d.wipe || d.reason === "secret_key_changed" || d.reason === "recovered") {
    forgetStaleAccount(email, e.message);
    return true;
  }
  set({ notice: e.message });
  return false;
}

/** Runs the SRP sign-in; turns a two-factor challenge into NeedsMfa for the UI. */
async function runLogin(email: string, secretKey: string, password: string, after: (r: LoginResult) => Promise<void>, stamp?: string) {
  set({ notice: null });
  try {
    const r = await login(api, { email, secretKey, password, stamp }, deviceName());
    await after(r);
  } catch (e) {
    if (e instanceof MfaRequiredError) {
      throw new NeedsMfa(
        async (c) => {
          try {
            await after(await e.complete(c));
          } catch (err) {
            if (err instanceof ApiError && err.code === "bad_code") throw new FriendlyError(err.message);
            if (err instanceof ApiError && err.code === "mfa_expired") throw new FriendlyError(err.message);
            friendly(err);
          }
        },
        e.methods,
        () => api.mfaWebauthnOptions(e.mfaToken),
        () => api.duoStart(e.mfaToken).catch(friendly),
      );
    }
    if (e instanceof SsoRequiredError) throw new NeedsSso(email);
    // This device's Secret Key was replaced elsewhere, or the device was removed: forget what it kept.
    if (e instanceof CredentialsChangedError && e.kind !== "password") throw forgetStaleAccount(email, e.message);
    if (e instanceof CredentialsChangedError) throw new FriendlyError(e.message);
    if (e instanceof ApiError && e.code === "session_revoked" && handleRevoked(e, email)) throw new SignInAgain(email, e.message);
    friendly(e);
  }
}

export async function signIn(email: string, secretKey: string, password: string) {
  email = email.trim().toLowerCase();
  if (!isValidSecretKey(secretKey)) throw new FriendlyError(t("That doesn't look like a valid Secret Key. It starts with K2- and has 7 groups."));
  const sk = formatSecretKey(secretKey);
  await runLogin(email, sk, password, async (r) => {
    remember(knownFrom(r.session, email, sk));
    set({ activeEmail: email });
    await afterUnlock(r.session.user, r.session.account, r.keys, { kdf: r.kdf, keyset: r.session.keyset });
  });
}

export async function unlock(password: string) {
  const k = activeKnown();
  if (!k) throw new FriendlyError(t("No account selected"));
  if (k.authMethod === "sso") throw new NeedsSso(k.email);
  if (!k.secretKey) throw new FriendlyError(t(NO_SECRET_KEY));
  // The browser knows it has no network: don't wait for a request to fail.
  if (typeof navigator !== "undefined" && navigator.onLine === false && (await unlockFromDevice(k, password))) return;
  try {
    await runLogin(k.email, k.secretKey, password, async (r) => {
      remember({ ...knownFrom(r.session, k.email, k.secretKey), lastUsed: Date.now() });
      await afterUnlock(r.session.user, r.session.account, r.keys, { kdf: r.kdf, keyset: r.session.keyset });
    }, k.stamp);
  } catch (e) {
    if (e instanceof ServerUnreachable && (await unlockFromDevice(k, password))) return;
    if (e instanceof FriendlyError && (e.message === t("Incorrect password, Secret Key or email address.") || e.message === t("Incorrect password."))) throw new FriendlyError(t("Incorrect password."));
    throw e;
  }
}

// ───────────────────────────── passkeys ─────────────────────────────

/** Signed in with a passkey only: this device never had the Secret Key, so anything needing the password can't run. */
export const NO_SECRET_KEY = msg("This device doesn't have your Secret Key, because you signed in with a passkey. Sign in once with your password and Secret Key (from your Emergency Kit) to do this.");

async function enterWithPasskey(r: PasskeyLoginResult) {
  const { session, keys, email } = r;
  let known = get().known.find((k) => k.email === email && k.userId === session.user.id);
  // A Secret Key kept here may have been replaced elsewhere since: then forget it rather than keep a stale one.
  if (known?.secretKey && known.stamp && known.stamp !== session.credentialStamp) {
    const change = (await api.srpStart(email, known.stamp).catch(() => null))?.credentialsChanged;
    if (change && change.kind !== "password") {
      forgetAccount(email);
      known = undefined;
    }
  }
  const account = { ...knownFrom(session, email, known?.secretKey ?? "") };
  remember(account);
  set({ activeEmail: email });
  await afterUnlock(session.user, session.account, keys, account.secretKey ? await copyInfoFor(account, session.keyset) : undefined);
}

/**
 * Signs in with a passkey: no email address, Secret Key or password. `expectEmail` unlocks that account only.
 */
export async function signInWithPasskey(expectEmail?: string) {
  set({ notice: null });
  try {
    await enterWithPasskey(await passkeyLogin(api, getPasskey, deviceName(), expectEmail));
  } catch (e) {
    if (e instanceof PasskeyMfaRequiredError) {
      throw new NeedsMfa(
        async (c) => {
          try {
            await enterWithPasskey(await e.complete(c));
          } catch (err) {
            friendly(err);
          }
        },
        e.methods,
        undefined,
        () => api.duoStart(e.mfaToken).catch(friendly),
      );
    }
    if (e instanceof PasskeyPrfError || e instanceof WebAuthnUserError) throw new FriendlyError(e.message);
    friendly(e);
  }
}

/** What a password account needs to keep an offline copy: its key-derivation parameters and encrypted keyset. */
interface DeviceCopyInfo {
  kdf: { salt: string; iterations: number };
  keyset: Keyset;
}

export async function afterUnlock(me: UserInfo, account: AccountInfo, keys: UnlockedKeyset, device?: DeviceCopyInfo) {
  const ring = new KeyRing(keys);
  // SSO accounts unlock through the identity provider, so they don't get an offline copy.
  copyCtx = device && me.authMethod !== "sso" ? { userId: me.id, email: me.email, kdf: device.kdf, keyset: device.keyset, records: null } : null;
  pendingCache.clear();
  set({ ...EMPTY, vaultKeys: ring.vaultKeys, items: {}, unsynced: {}, pendingDevices: [], me, account, keys, ring, offlineEdits: canQueue() });
  await refreshMe();
  // changes made offline earlier (sent by the sync below; shown until then)
  await refreshPending();
  if (!get().mfaSetupRequired) await sync(true);
  set({ phase: "unlocked" });
}

export async function refreshMe() {
  try {
    const info = await api.me();
    set({ me: info.user, account: info.account, policies: info.policies, mfaSetupRequired: info.mfaSetupRequired, recoveryPublicKey: info.recoveryPublicKey, sso: info.sso });
  } catch {
    /* keep what we have */
  }
}

// ───────────────────────────── offline copy ─────────────────────────────

/** This session's material for the device's offline copy (see OfflineCopy in @openpassword/core: ciphertext only). */
interface CopyContext extends DeviceCopyInfo {
  userId: string;
  email: string;
  /** null until the first full sync of this session (a delta alone isn't a complete copy) */
  records: OfflineRecords | null;
}
let copyCtx: CopyContext | null = null;
/** copy writes and deletes run in order, so a sign-out's delete can't be overtaken by an earlier write */
let copyWrites: Promise<void> = Promise.resolve();

const offlineAllowed = () => usePrefs.getState().offlineAccess;

function persistCopy() {
  const ctx = copyCtx;
  const { me, account, policies } = get();
  if (!ctx?.records || !me || !account || !offlineAllowed()) return;
  const copy: OfflineCopy = { version: OFFLINE_COPY_VERSION, userId: ctx.userId, email: ctx.email, kdf: ctx.kdf, keyset: ctx.keyset, user: me, account, policies, savedAt: Date.now(), ...ctx.records };
  copyWrites = copyWrites.then(() => (copyCtx === ctx ? saveCopy(copy) : undefined));
}

/** Deletes the account's offline copy on this device (and with `outbox`, its changes that haven't synced yet). */
function dropCopy(userId: string | undefined, o: { outbox?: boolean } = {}) {
  if (!userId) return;
  if (copyCtx?.userId === userId) {
    copyCtx = null;
    set({ offlineEdits: false });
  }
  copyWrites = copyWrites.then(() => deleteCopy(userId));
  if (o.outbox) {
    if (get().me?.id === userId) pendingCache.clear();
    copyWrites = copyWrites.then(() => deleteOutbox(userId));
  }
}

/**
 * What this session knows about deriving the account unlock key on this device (key-derivation parameters and the
 * encrypted keyset; nothing secret). Desktop app: the AutoFill extension unlocks its index with the password.
 */
export const unlockMaterial = (): DeviceCopyInfo | null => (copyCtx ? { kdf: copyCtx.kdf, keyset: copyCtx.keyset } : null);

/**
 * Device setting: keep an encrypted copy for unlocking without the server. Turning it off deletes every copy here;
 * it's refused while changes made offline are waiting to sync (they'd have nowhere to stay).
 */
export function setOfflineAccess(on: boolean) {
  if (!on && unsyncedCount() > 0) throw new FriendlyError(t("Some changes made offline haven't synced yet. Turn off offline access once they have."));
  setPrefs({ offlineAccess: on });
  if (on) persistCopy();
  else copyWrites = copyWrites.then(deleteAllCopies);
  set({ offlineEdits: canQueue() });
}

/** Unlocks from this device's offline copy (the server is unreachable). Returns false when there's no usable copy. */
async function unlockFromDevice(k: KnownAccount, password: string): Promise<boolean> {
  if (!offlineAllowed()) return false;
  const copy = await loadCopy(k.userId);
  if (!copy || copy.email !== k.email) return false;
  let r: Awaited<ReturnType<typeof unlockOfflineCopy>>;
  try {
    r = await unlockOfflineCopy(copy, password, k.secretKey);
  } catch (e) {
    if (e instanceof OfflinePasswordError) {
      throw new FriendlyError(t("Incorrect password. If you changed it on another device, use your previous password until OpenPassword can reach the server."));
    }
    throw e;
  }
  await enterDeviceCopy(k, copy, r);
  return true;
}

/**
 * Shows an opened offline copy, with the changes made offline on top. Item changes are kept on this device until the
 * server can be reached again.
 */
async function enterDeviceCopy(k: KnownAccount, copy: OfflineCopy, r: Awaited<ReturnType<typeof unlockOfflineCopy>>) {
  copyCtx = { userId: copy.userId, email: copy.email, kdf: copy.kdf, keyset: copy.keyset, records: { serverTime: copy.serverTime, vaults: copy.vaults, items: copy.items, travelMode: copy.travelMode, ...(copy.collections ? { collections: copy.collections } : {}) } };
  pendingCache.clear();
  remember({ ...k, lastUsed: Date.now() });
  set({
    ...EMPTY,
    vaultKeys: r.ring.vaultKeys,
    items: r.state.items,
    unsynced: {},
    vaults: r.state.vaults,
    pendingDevices: [],
    me: copy.user,
    account: copy.account,
    policies: copy.policies ?? DEFAULT_POLICIES,
    keys: r.keys,
    ring: r.ring,
    syncAt: copy.serverTime,
    travelMode: copy.travelMode,
    lastSyncedAt: copy.savedAt,
    offline: true,
    offlineEdits: canQueue(),
    syncError: t("Can't reach the server"),
  });
  await refreshPending();
  await afterSync(copy.collections, false);
  set({ phase: "unlocked" });
}

// ───────────────────────────── unlock with the account key (desktop app: Touch ID) ─────────────────────────────

/** The account key this device holds no longer opens the account (e.g. after account recovery). */
export class AccountKeyRejected extends FriendlyError {}

const sameBlob = (a: unknown, b: unknown) => JSON.stringify(a) === JSON.stringify(b);

/** Key-derivation parameters for the offline copy: from the copy already on this device, or from the server. */
async function copyInfoFor(k: KnownAccount, keyset: Keyset): Promise<DeviceCopyInfo | undefined> {
  if (!offlineAllowed()) return undefined;
  const copy = await loadCopy(k.userId);
  if (copy && copy.email === k.email && sameBlob(copy.keyset.encSymKey, keyset.encSymKey)) return { kdf: copy.kdf, keyset };
  try {
    const st = await api.srpStart(k.email);
    return { kdf: { salt: st.salt, iterations: st.iterations }, keyset };
  } catch {
    return undefined;
  }
}

/**
 * Unlocks with the account's symmetric key (released by the desktop app after Touch ID) instead of the password:
 *  - server reachable and this device's session still valid → the keyset from /api/me,
 *  - server unreachable → this device's offline copy,
 *  - session ended (or it belongs to another account) → false: the password is needed.
 * Throws AccountKeyRejected when the key doesn't open the account.
 */
export async function unlockWithAccountKey(symRaw: Uint8Array<ArrayBuffer>): Promise<boolean> {
  const k = activeKnown();
  if (!k || k.authMethod === "sso") return false;
  const rejected = () => new AccountKeyRejected(t("Touch ID unlock was turned off because your account key changed. Unlock with your password."));
  let info: Awaited<ReturnType<typeof api.me>>;
  try {
    if (typeof navigator !== "undefined" && navigator.onLine === false) throw new TypeError("offline");
    info = await api.me();
  } catch (e) {
    if (!isUnreachable(e)) {
      if (e instanceof ApiError && e.status === 401) {
        // removed elsewhere, or the Secret Key replaced: forget the account here (Touch ID unlock and AutoFill too) and say why
        if (handleRevoked(e, k.email)) throw new SignInAgain(k.email, e.message);
        return false;
      }
      friendly(e);
    }
    if (!offlineAllowed()) return false;
    const copy = await loadCopy(k.userId);
    if (!copy || copy.email !== k.email) return false;
    let keys: UnlockedKeyset;
    try {
      keys = await unlockKeysetWithSymKey(symRaw, copy.keyset);
    } catch {
      throw rejected();
    }
    const ring = new KeyRing(keys);
    const state = await applySync(ring, { serverTime: copy.serverTime, vaults: copy.vaults, items: copy.items, travelMode: copy.travelMode, recoveryPublicKey: null }, {}, true);
    await enterDeviceCopy(k, copy, { keys, ring, state });
    return true;
  }
  if (info.user.id !== k.userId) return false;
  let keys: UnlockedKeyset;
  try {
    keys = await unlockKeysetWithSymKey(symRaw, info.keyset);
  } catch {
    throw rejected();
  }
  remember({ ...k, lastUsed: Date.now() });
  await afterUnlock(info.user, info.account, keys, await copyInfoFor(k, info.keyset));
  return true;
}

function lockLocal() {
  copyCtx = null;
  pendingCache.clear(); // changes made offline stay queued on the device (encrypted)
  void flushUsage();
  clearVaultModel();
  set({ ...EMPTY, vaultKeys: new Map(), items: {}, unsynced: {}, pendingDevices: [] });
}

export function lock() {
  if (get().phase !== "unlocked") return;
  lockLocal();
  set({ phase: "locked" });
}

export async function signOut() {
  const email = get().activeEmail;
  try {
    await api.signout();
  } catch {
    /* already signed out */
  }
  lockLocal();
  if (email) forgetAccount(email);
}

// ───────────────────────────── sign up ─────────────────────────────

export interface SignUpInput {
  name: string;
  email: string;
  password: string;
  accountType: AccountType;
  accountName?: string;
  inviteToken?: string;
  /** from confirming the email address with the emailed code (not needed with an invitation) */
  emailToken?: string;
}

export const DEFAULT_VAULT_ATTRS: VaultAttrs = { name: "Personal", description: "", icon: "personal", color: "#4f7cff" };

export async function signUp(input: SignUpInput, secretKey = generateSecretKey()): Promise<{ secretKey: string }> {
  const email = input.email.trim().toLowerCase();
  try {
    const m = await createAccountMaterial(email, input.password, secretKey);
    const personal = await newVaultRecord(DEFAULT_VAULT_ATTRS, "personal", m.keys.publicKey);
    const s = await api.signup({
      account: input.inviteToken ? undefined : { name: input.accountName || input.name, type: input.accountType },
      inviteToken: input.inviteToken,
      user: { name: input.name.trim(), email },
      salt: m.salt,
      iterations: m.iterations,
      verifier: m.verifier,
      keyset: m.keyset,
      vault: { id: personal.record.id, encAttrs: personal.record.encAttrs, encVaultKey: personal.record.encVaultKey },
      deviceName: deviceName(),
      emailToken: input.emailToken,
    });
    remember(knownFrom(s, email, secretKey));
    set({ activeEmail: email });
    await afterUnlock(s.user, s.account, m.keys, { kdf: { salt: m.salt, iterations: m.iterations }, keyset: m.keyset });
    if (!input.inviteToken && input.accountType !== "individual") await setupTeamAccount();
    // Guests have no Personal vault (the server ignores the one sent), so no starter items.
    if (s.user.role !== "guest") await createStarterKit(input, secretKey, personal.record.id);
    return { secretKey };
  } catch (e) {
    if (e instanceof ApiError && e.code === "email_unverified") throw new EmailUnverifiedError(t("Your email confirmation expired. Confirm your email address again."));
    friendly(e);
  }
}

/**
 * Family and team accounts: create the account recovery key, give the built-in Team Members group its
 * keys, and create the Shared vault that everyone gets through that group.
 */
export async function setupTeamAccount() {
  const me = get().me!;
  const keys = get().keys!;
  const recovery = await createSharedKeypair(RECOVERY_AAD);
  await api.putRecoveryKeys({
    publicKey: recovery.publicKeyJwk,
    encPrivateKey: recovery.encPrivateKey,
    keys: [{ userId: me.id, encKey: await wrapVaultKey(recovery.holderKey, keys.publicKey) }],
  });
  await keyTrust(truster()).set(pinSubject.recovery(get().account!.id), recovery.publicKeyJwk, true);
  set({ recoveryPublicKey: recovery.publicKeyJwk });
  const team = (await api.groups()).find((g) => g.builtin && g.name === "Team Members");
  let teamPublic: CryptoKey | null = null;
  if (team && !team.publicKey) {
    const gk = await createSharedKeypair(groupAad(team.id));
    await api.initGroupKeys(team.id, { publicKey: gk.publicKeyJwk, encPrivateKey: gk.encPrivateKey, keys: [{ userId: me.id, encGroupKey: await wrapVaultKey(gk.holderKey, keys.publicKey) }] });
    await keyTrust(truster()).set(pinSubject.group(team.id), gk.publicKeyJwk, true);
    teamPublic = gk.publicKey;
  }
  const vaultId = await createVault({ name: "Shared", description: t("Items everyone in the account can use."), icon: "home", color: "#30a46c" }, "everyone");
  const key = get().ring!.vaultKeys.get(vaultId);
  if (team && teamPublic && key) await api.grantVaultGroup(vaultId, { groupId: team.id, permission: "edit", encVaultKey: await wrapVaultKey(key, teamPublic) });
  await sync();
}

async function createStarterKit(input: SignUpInput, secretKey: string, vaultId: string) {
  const me = get().me!;
  const login = newItem("LOGIN", vaultId, me.id);
  login.title = `OpenPassword Account (${input.name.trim()})`;
  login.sections[0].fields.find((f) => f.purpose === "USERNAME")!.value = input.email.trim().toLowerCase();
  login.sections[0].fields.find((f) => f.purpose === "PASSWORD")!.value = input.password;
  if (secretKey) login.sections[0].fields.push({ id: newId(), type: "concealed", label: t("Secret Key"), value: secretKey });
  login.websites = [{ ...newWebsite(window.location.origin), label: t("sign-in address") }];
  login.tags = ["Starter Kit"];
  login.notes = "Your Secret Key and password are both needed to sign in on a new device. Keep a copy of your Emergency Kit somewhere safe.";

  const identity = newItem("IDENTITY", vaultId, me.id);
  const [first, ...last] = input.name.trim().split(/\s+/);
  identity.title = input.name.trim();
  const ident = identity.sections.find((s) => s.title === "Identification")!;
  ident.fields.find((f) => f.label === "first name")!.value = first ?? "";
  ident.fields.find((f) => f.label === "last name")!.value = last.join(" ");
  identity.sections.find((s) => s.title === "Internet Details")!.fields.find((f) => f.label === "email")!.value = input.email.trim().toLowerCase();
  identity.tags = ["Starter Kit"];
  identity.createdAt = login.createdAt + 1;
  identity.updatedAt = identity.createdAt;
  if (input.password) await saveItem(login);
  await saveItem(identity);
}

// ───────────────────────────── single sign-on ─────────────────────────────

interface DeviceRecord {
  deviceId?: string;
  /** AES key (base64) that wraps the account key on this device */
  deviceKey?: string;
  pendingId?: string;
  pendingPrivateKey?: string;
}
const DEVICES_KEY = "opw.devices";

function devices(): Record<string, DeviceRecord> {
  try {
    return JSON.parse(localStorage.getItem(DEVICES_KEY) || "{}");
  } catch {
    return {};
  }
}
function saveDevice(email: string, d: DeviceRecord | null) {
  const all = devices();
  if (d) all[email] = d;
  else delete all[email];
  try {
    localStorage.setItem(DEVICES_KEY, JSON.stringify(all));
  } catch {
    /* ignore */
  }
}
function forgetDevice(email: string) {
  saveDevice(email, null);
}
export const deviceFor = (email: string) => devices()[email] ?? null;

/** Sends the browser to the identity provider. */
export function startSso(email: string, inviteToken?: string) {
  const q = new URLSearchParams({ email: email.trim().toLowerCase() });
  if (inviteToken) q.set("invite", inviteToken);
  window.location.href = `/api/auth/sso/start?${q}`;
}

/** After the identity provider: create an SSO account (no password) with this browser as its first trusted device. */
export async function completeSsoSignup(): Promise<void> {
  const { fromB64, toB64, importAesKey, randomBytes, createKeyset } = await import("@openpassword/core");
  try {
    const pending = (await (await fetch("/api/auth/sso/pending", { cache: "no-store" })).json()) as { email?: string; name: string; accountName: string; recoveryPublicKey: PublicKeyJwk | null; error?: string };
    if (!pending.email) throw new FriendlyError(pending.error ?? t("Your single sign-on session expired. Start again from your invitation."));
    const deviceRaw = randomBytes(32);
    const { keyset, unlocked } = await createKeyset(await importAesKey(deviceRaw));
    const personal = await newVaultRecord(DEFAULT_VAULT_ATTRS, "personal", unlocked.publicKey);
    const recoveryPub = pending.recoveryPublicKey ? await importPublicKey(pending.recoveryPublicKey) : null;
    const s = await api.ssoSignupComplete({
      keyset,
      vault: { id: personal.record.id, encAttrs: personal.record.encAttrs, encVaultKey: personal.record.encVaultKey },
      device: { name: deviceName(), encSymKey: keyset.encSymKey },
      recoveryEncSymKey: recoveryPub ? await wrapRaw(await rawSymKey(unlocked), recoveryPub) : null,
    });
    saveDevice(pending.email, { deviceId: s.deviceId, deviceKey: toB64(deviceRaw) });
    // the recovery key we just wrapped to is the one to expect from now on
    if (pending.recoveryPublicKey) await keyTrust({ userId: s.user.id, keys: unlocked }).set(pinSubject.recovery(s.account.id), pending.recoveryPublicKey, false);
    void fromB64;
    remember(knownFrom(s, pending.email, ""));
    set({ activeEmail: pending.email });
    await afterUnlock(s.user, s.account, unlocked);
    if (s.user.role !== "guest") await createStarterKit({ name: s.user.name, email: pending.email, password: "", accountType: s.account.type }, "", personal.record.id);
  } catch (e) {
    friendly(e);
  }
}

export type SsoSigninState = { kind: "unlocked" } | { kind: "approval"; deviceId: string };

/** The signed-in SSO person while this device waits for approval (the link's session id includes their user id). */
let ssoPending: { userId: string; email: string } | null = null;

/** After the identity provider on sign-in: unlock with this device's key, or ask to be linked by another device. */
export async function completeSsoSignin(): Promise<SsoSigninState> {
  const { decryptBytes, fromB64, importAesKey, unlockKeysetWithSymKey } = await import("@openpassword/core");
  try {
    const info = await api.me();
    const email = info.user.email;
    remember({ ...knownFrom({ token: "", user: info.user, account: info.account, keyset: info.keyset }, email, ""), lastUsed: Date.now() });
    set({ activeEmail: email, notice: null });
    const d = deviceFor(email);
    if (d?.deviceId && d.deviceKey) {
      try {
        const r = await api.deviceKey(d.deviceId);
        if (r.state === "trusted" && r.encSymKey) {
          const symRaw = await decryptBytes(await importAesKey(fromB64(d.deviceKey)), r.encSymKey, "OPW-SYM-KEY");
          await afterUnlock(info.user, info.account, await unlockKeysetWithSymKey(symRaw, info.keyset));
          return { kind: "unlocked" };
        }
      } catch (e) {
        if (!(e instanceof ApiError && e.status === 404)) throw e;
      }
    }
    if (d?.pendingId) {
      const r = await api.deviceKey(d.pendingId).catch(() => null);
      // this session's own request (the page was reloaded): keep waiting for it
      if (r?.mine && r.state === "pending") {
        ssoPending = { userId: info.user.id, email };
        linkAnswer = null;
        return { kind: "approval", deviceId: d.pendingId };
      }
      // a request from an earlier sign-in on this browser belonged to that session: replace it
      if (r) await api.removeDevice(d.pendingId).catch(() => {});
    }
    const { id } = await api.registerDevice({ name: deviceName() });
    saveDevice(email, { pendingId: id });
    ssoPending = { userId: info.user.id, email };
    linkAnswer = null;
    return { kind: "approval", deviceId: id };
  } catch (e) {
    friendly(e);
  }
}

/** What the new device shows while it waits to be linked (see DeviceLinkWait). */
export type DeviceLinkView =
  /** nobody has started approving yet (or the approver is starting over) */
  | { kind: "waiting"; failures: number }
  /** an approver started: enter the code it shows */
  | { kind: "code"; round: number; failures: number; maxFailures: number; approver: { kind: "device" | "admin"; name: string } | null }
  /** this device answered: waiting for the approver to check it */
  | { kind: "verifying" }
  | { kind: "unlocked" }
  /** the request is gone (denied, too many wrong codes, or the approval couldn't be verified) */
  | { kind: "cancelled"; message: string };

let linkAnswer: { round: number; state: import("@openpassword/core").LinkDeviceState } | null = null;
let linkRound: import("@openpassword/core").DeviceLinkRound | null = null;

/**
 * New device, polled every few seconds: follows the code-checked link (packages/core/src/device-link.ts). Once the
 * approver's confirmation verifies, opens the account key, keeps it wrapped by a new device key, and unlocks.
 */
export async function pollDeviceLink(): Promise<DeviceLinkView> {
  const { encryptBytes, importAesKey, jwkThumbprint, linkDeviceOpen, randomBytes, toB64, unlockKeysetWithSymKey, LinkCodeMismatchError } = await import("@openpassword/core");
  const email = ssoPending?.email ?? get().activeEmail!;
  const d = deviceFor(email);
  if (!d?.pendingId) return { kind: "cancelled", message: t("This request is no longer valid. Sign in again.") };
  let r: Awaited<ReturnType<typeof api.deviceKey>>;
  try {
    r = await api.deviceKey(d.pendingId);
  } catch (e) {
    if (e instanceof ApiError && (e.status === 404 || e.status === 401)) {
      saveDevice(email, null);
      return { kind: "cancelled", message: e.status === 401 && e.code === "session_revoked" ? t("The request was cancelled: the code was entered wrong too many times, or it was denied. Sign in again to start over.") : t("The request was denied or expired. Sign in again to start over.") };
    }
    throw e;
  }
  const link = r.link ?? null;
  linkRound = link;
  if (r.state === "approved" && link?.final && linkAnswer && link.round === linkAnswer.round) {
    try {
      const opened = await linkDeviceOpen(linkAnswer.state, link.final);
      const info = await api.me();
      if (opened.publicKeyThumbprint !== (await jwkThumbprint(info.keyset.publicKey))) throw new LinkCodeMismatchError(t("The account keys the server sent don't match the approving device's."));
      const keys = await unlockKeysetWithSymKey(opened.symKey, info.keyset);
      const deviceRaw = randomBytes(32);
      await api.finalizeDevice(d.pendingId, await encryptBytes(await importAesKey(deviceRaw), opened.symKey, "OPW-SYM-KEY"));
      saveDevice(email, { deviceId: d.pendingId, deviceKey: toB64(deviceRaw) });
      linkAnswer = null;
      await afterUnlock(info.user, info.account, keys);
      return { kind: "unlocked" };
    } catch (e) {
      // Whatever arrived didn't come from someone who knows the code: don't use it, and drop the request.
      linkAnswer = null;
      await api.removeDevice(d.pendingId).catch(() => {});
      saveDevice(email, null);
      return { kind: "cancelled", message: e instanceof LinkCodeMismatchError ? t("{message} Sign in again to start over.", { message: e.message }) : t("The approval couldn't be verified. Sign in again to start over.") };
    }
  }
  if (r.state === "approved") {
    // approved for an answer this page no longer remembers (it was reloaded in between): it can't be opened here
    await api.removeDevice(d.pendingId).catch(() => {});
    saveDevice(email, null);
    return { kind: "cancelled", message: t("This page was reloaded during the approval, so it can't finish. Sign in again to start over.") };
  }
  if (!link || !link.a) return { kind: "waiting", failures: link?.failures ?? 0 };
  if (link.b && !(linkAnswer && linkAnswer.round === link.round)) return { kind: "verifying" };
  if (linkAnswer && linkAnswer.round === link.round) return { kind: "verifying" };
  return { kind: "code", round: link.round, failures: link.failures, maxFailures: link.maxFailures, approver: link.approver };
}

/** New device: the person typed the code shown on the approving device. */
export async function submitLinkCode(code: string) {
  const { linkDeviceRespond, isValidLinkCode } = await import("@openpassword/core");
  if (!isValidLinkCode(code)) throw new FriendlyError(t("Enter the 6-character code shown on your other device."));
  const email = ssoPending?.email ?? get().activeEmail!;
  const d = deviceFor(email);
  const link = linkRound;
  if (!d?.pendingId || !link?.a) throw new FriendlyError(t("The approving device hasn't started yet."));
  const userId = ssoPending?.userId ?? (await api.me()).user.id;
  const { message, state } = await linkDeviceRespond({ userId, deviceId: d.pendingId }, code, link.a);
  try {
    await api.linkReply(d.pendingId, link.round, message);
  } catch (e) {
    if (e instanceof ApiError && e.code === "link_round") throw new FriendlyError(e.message);
    friendly(e);
  }
  linkAnswer = { round: link.round, state };
}

/**
 * Approving side of a device link (one of my devices, or an administrator with the recovery key). `start()` shows a
 * new code; `check()` is polled until the new device answers, then releases the account key only if the answer proves
 * the same code was typed there.
 */
export class DeviceApproval {
  private state: import("@openpassword/core").LinkApproverState | null = null;
  round = 0;
  code = "";
  private target: { userId: string; deviceId: string };
  private secret: () => Promise<{ symKey: Uint8Array; publicKey: PublicKeyJwk }>;
  private ops: {
    start: (a: import("@openpassword/core").LinkMessageA) => Promise<import("@openpassword/core").DeviceLinkRound>;
    status: () => Promise<import("@openpassword/core").DeviceLinkRound>;
    confirm: (round: number, f: import("@openpassword/core").LinkMessageFinal) => Promise<void>;
    fail: (round: number) => Promise<import("@openpassword/core").DeviceLinkRound | null>;
    abandon: () => Promise<void>;
  };

  constructor(target: { userId: string; deviceId: string }, secret: DeviceApproval["secret"], ops: DeviceApproval["ops"]) {
    this.target = target;
    this.secret = secret;
    this.ops = ops;
  }

  /** One of my own devices approving another of mine. */
  static own(device: DeviceInfo): DeviceApproval {
    const me = get().me!;
    return new DeviceApproval(
      { userId: me.id, deviceId: device.id },
      async () => ({ symKey: await rawSymKey(get().keys!), publicKey: get().keys!.publicKeyJwk }),
      {
        start: (a) => api.linkStart(device.id, a),
        status: () => api.linkStatus(device.id),
        confirm: (round, f) => api.linkConfirm(device.id, round, f),
        fail: (round) => api.linkFail(device.id, round),
        abandon: () => api.linkAbandon(device.id),
      },
    );
  }

  /** Starts a round: a new code to show. */
  async start(): Promise<{ code: string; round: number; failures: number }> {
    const { linkApproverStart } = await import("@openpassword/core");
    const s = await linkApproverStart(this.target);
    try {
      const r = await this.ops.start(s.message);
      this.state = s.state;
      this.round = r.round;
      this.code = s.code;
      return { code: s.code, round: r.round, failures: r.failures };
    } catch (e) {
      friendly(e);
    }
  }

  /** Stops showing the code (the dialog closed): the round ends so another device can approve. */
  async abandon() {
    if (!this.state) return;
    this.state = null;
    await this.ops.abandon().catch(() => {});
  }

  /** "waiting" until the new device answers; "approved"; "mismatch" (start again); "cancelled" (too many tries); "expired". */
  async check(): Promise<{ result: "waiting" | "approved" | "mismatch" | "cancelled" | "expired"; failures: number; maxFailures: number }> {
    const { linkApproverFinish, LinkCodeMismatchError, LinkProtocolError } = await import("@openpassword/core");
    let r: import("@openpassword/core").DeviceLinkRound;
    try {
      r = await this.ops.status();
    } catch (e) {
      if (e instanceof ApiError && e.status === 404) return { result: "cancelled", failures: 0, maxFailures: 3 };
      friendly(e);
    }
    const base = { failures: r.failures, maxFailures: r.maxFailures };
    if (!this.state || r.round !== this.round || r.expiresAt < Date.now()) return { result: "expired", ...base };
    if (!r.b) return { result: "waiting", ...base };
    try {
      const final = await linkApproverFinish(this.state, r.b, await this.secret());
      await this.ops.confirm(this.round, final);
      this.state = null;
      set((s) => ({ pendingDevices: s.pendingDevices.filter((d) => d.id !== this.target.deviceId) }));
      return { result: "approved", ...base };
    } catch (e) {
      if (!(e instanceof LinkCodeMismatchError || e instanceof LinkProtocolError)) friendly(e);
      this.state = null;
      const after = await this.ops.fail(this.round).catch(() => null);
      if (!after) {
        set((s) => ({ pendingDevices: s.pendingDevices.filter((d) => d.id !== this.target.deviceId) }));
        return { result: "cancelled", failures: r.maxFailures, maxFailures: r.maxFailures };
      }
      return { result: "mismatch", failures: after.failures, maxFailures: after.maxFailures };
    }
  }
}

export async function denyDevice(device: DeviceInfo) {
  await api.removeDevice(device.id);
  set((s) => ({ pendingDevices: s.pendingDevices.filter((d) => d.id !== device.id) }));
}

// ───────────────────────────── account recovery (the person being recovered) ─────────────────────────────

export async function recoverAccount(token: string, email: string, password: string): Promise<{ secretKey: string }> {
  try {
    const secretKey = generateSecretKey();
    const m = await createAccountMaterial(email, password, secretKey);
    await api.recoverySubmit({ token, salt: m.salt, iterations: m.iterations, verifier: m.verifier, keyset: m.keyset });
    const k = get().known.find((x) => x.email === email);
    if (k) dropCopy(k.userId); // encrypted with the old password and Secret Key
    if (k) forgetDesktopAccount(k.userId); // the recovered account has new keys
    if (k) remember({ ...k, secretKey, authMethod: "password", lastUsed: Date.now() });
    forgetDevice(email);
    return { secretKey };
  } catch (e) {
    friendly(e);
  }
}

// ───────────────────────────── sync ─────────────────────────────

let syncPromise: Promise<void> | null = null;

export function sync(full = false): Promise<void> {
  const ring = get().ring;
  if (!ring) return Promise.resolve();
  syncPromise ??= (async () => {
    set({ syncing: true });
    try {
      // First the changes made offline, in order (see flushOutbox); then what changed on the server.
      let flushError: string | null = null;
      try {
        await flushOutbox(ring);
      } catch (e) {
        // network down, session over, two-factor setup required: handled below like any failed sync
        if (isUnreachable(e) || (e instanceof ApiError && (e.status === 401 || e.code === "mfa_setup_required"))) throw e;
        // the server answered but couldn't take them now (busy, error): they stay queued; fetch anyway
        flushError = e instanceof Error ? e.message : t("Sync failed");
      }
      const previousVaults = new Set(get().vaults.map((v) => v.id));
      const wasTraveling = get().travelMode;
      const r = await api.sync(full ? undefined : get().syncAt || undefined);
      const st = await applySync(ring, r, get().items, full);
      if (get().ring !== ring) return; // locked meanwhile: don't bring decrypted items back
      const wasOffline = get().offline;
      set({ vaults: st.vaults, items: withPending(st.items), syncAt: st.serverTime, travelMode: st.travelMode, recoveryPublicKey: r.recoveryPublicKey, syncError: flushError, lastSyncedAt: Date.now(), offline: false });
      forgetGoneItems();
      void refreshPending(); // another tab may have queued or sent changes
      if (st.travelMode && !wasTraveling) travelModeStarted();
      void afterSync(r.collections, full); // collections, attachment clean-up (lib/vault-model.ts)
      const ctx = copyCtx;
      if (ctx && (full || ctx.records) && syncChangesRecords(ctx.records, r, full)) {
        ctx.records = mergeSyncRecords(ctx.records, r, full);
        persistCopy();
      }
      if (wasOffline) void refreshMe().then(persistCopy);
      if (r.recoveryPublicKey && st.needsRecoveryWrap.length) void addTrustedRecoveryWraps(ring, st.needsRecoveryWrap, r.recoveryPublicKey);
      if (get().me?.authMethod === "sso") {
        api.devices().then((d) => set({ pendingDevices: d.filter((x) => x.state === "pending") })).catch(() => {});
      }
      syncPromise = null;
      // A vault I didn't have before (new grant, group membership…): fetch all of its items.
      if (!full && st.vaults.some((v) => !previousVaults.has(v.id))) return sync(true);
    } catch (e) {
      if (e instanceof ApiError && e.status === 401) {
        // The session ended — possibly because this device was removed or the person suspended — so the
        // device's offline copy goes too. The next unlock (online) makes a new one. When the device was removed or
        // its Secret Key replaced, everything it kept for the account goes (see handleRevoked).
        dropCopy(get().me?.id);
        lockLocal();
        if (handleRevoked(e, get().activeEmail)) set({ phase: get().known.length ? "locked" : "signedOut" });
        else set({ phase: "locked" });
      } else if (e instanceof ApiError && e.code === "mfa_setup_required") {
        set({ mfaSetupRequired: true });
      } else if (isUnreachable(e)) {
        if (get().ring === ring) set({ offline: true, syncError: t("Can't reach the server") });
      } else set({ syncError: e instanceof Error ? e.message : t("Sync failed") });
    } finally {
      set({ syncing: false });
      syncPromise = null;
    }
  })();
  return syncPromise;
}

let syncTimer: ReturnType<typeof setTimeout> | null = null;
function syncSoon() {
  if (syncTimer) clearTimeout(syncTimer);
  syncTimer = setTimeout(() => {
    syncTimer = null;
    void sync();
  }, 1500);
}

// ───────────────────────────── changes made offline ─────────────────────────────
//
// While the server can't be reached, item changes (new items, edits, favorites, archiving, Recently Deleted and
// restoring) go into a queue on this device instead: each item encrypted with its vault key, exactly as the server
// would store it (Outbox in @openpassword/core, kept in IndexedDB next to the offline copy — lib/offline-store.ts).
// They show right away, marked "Waiting to sync", survive reloads and locking, and are sent in order at the next
// sync. Conflicts with changes made elsewhere are merged when they touch different things, otherwise both versions
// are kept (core/outbox.ts); the person is told either way.

/** This session's view of the queue: each queued item decrypted once (by queue position `seq`), by item id. */
const pendingCache = new Map<string, { seq: number; item: Item }>();
/** the replay running now, if any (saving an item that's being replayed waits for it) */
let flushing: Promise<void> | null = null;
/** queue reads and writes of this tab run one at a time */
let outboxChain: Promise<unknown> = Promise.resolve();
function serial<T>(fn: () => Promise<T>): Promise<T> {
  const p = outboxChain.then(fn);
  outboxChain = p.catch(() => {});
  return p;
}

/** Changes can be kept on this device: it keeps an offline copy (password account, offline access on). */
const canQueue = () => !!copyCtx && offlineAllowed();

/** How many items have changes waiting to sync. */
export const unsyncedCount = () => Object.keys(get().unsynced).length;

/** `items` with the changes made offline on top (only in vaults this session can still open: not hidden by Travel Mode). */
function withPending(items: Record<string, Item>): Record<string, Item> {
  if (!pendingCache.size) return items;
  const keys = get().ring?.vaultKeys;
  const out = { ...items };
  for (const [id, p] of pendingCache) if (keys?.has(p.item.vaultId)) out[id] = p.item;
  return out;
}

const recordOfEntry = (e: OutboxEntry): ItemRecord => ({ id: e.itemId, vaultId: e.vaultId, enc: e.enc, state: e.state, version: e.baseVersion, updatedAt: e.queuedAt, deleted: false });

/** Reads the queue (another tab may have changed it) and shows its changes, marked as waiting to sync. */
function refreshPending(): Promise<void> {
  return serial(async () => {
    const { me, ring } = get();
    if (!me || !ring) return;
    const entries = await loadOutbox(me.id);
    const next = new Map<string, { seq: number; item: Item }>();
    for (const e of entries) {
      const have = pendingCache.get(e.itemId);
      if (have && have.seq === e.seq) {
        next.set(e.itemId, have);
        continue;
      }
      const key = ring.vaultKeys.get(e.vaultId);
      if (!key) continue; // a vault this device can't open now: the next sync sends it, and reports a refusal
      try {
        next.set(e.itemId, { seq: e.seq, item: await decryptItem(key, recordOfEntry(e)) });
      } catch {
        /* damaged: the next sync reports it */
      }
    }
    if (get().ring !== ring) return; // locked meanwhile
    const gone = [...pendingCache.keys()].filter((id) => !next.has(id));
    pendingCache.clear();
    for (const [id, p] of next) pendingCache.set(id, p);
    set((s) => {
      const items = withPending(s.items);
      // sent by another tab: what it saved comes with the next sync; a new item it couldn't save goes
      for (const id of gone) if (items[id]?.version === 0) delete items[id];
      return { items, unsynced: Object.fromEntries([...next.keys()].map((id) => [id, true as const])) };
    });
  });
}

/** The item as the server has it (the base of a first offline change): its ciphertext from the offline copy, or re-encrypted. */
async function baseOf(prev: Item, key: CryptoKey): Promise<OutboxBase> {
  const rec = copyCtx?.records?.items.find((r) => r.id === prev.id && r.version === prev.version);
  if (rec) return { vaultId: rec.vaultId, state: rec.state, enc: rec.enc };
  const e = await encryptItem(key, prev);
  return { vaultId: prev.vaultId, state: e.state, enc: e.enc };
}

/**
 * Keeps a change on this device to be sent later. Checked first against the vault permissions this device knows, so
 * nothing is queued that the server would refuse (as far as anyone can tell offline).
 */
function queueSave(item: Item, prev: Item | undefined, key: CryptoKey, opts: { import?: boolean }): Promise<Item> {
  const { me, ring } = get();
  if (!me || !canQueue()) return Promise.reject(new FriendlyError(t("You're offline. Changes can be saved once OpenPassword reconnects.")));
  if (opts.import) return Promise.reject(new FriendlyError(t(NEEDS_SERVER.import)));
  return serial(async () => {
    const queued = (await loadOutbox(me.id)).find((e) => e.itemId === item.id);
    // what the server has: the version a queued change is based on, or the item as last synced (none: a new item)
    const server = queued ? queued.base : prev && prev.version > 0 ? { vaultId: prev.vaultId, state: itemState(prev) } : null;
    if ((server && server.vaultId !== item.vaultId) || (queued && queued.vaultId !== item.vaultId)) throw new FriendlyError(t(NEEDS_SERVER.move));
    const missing = missingPermission(get().vaults, permissionsForSave(server && { vaultId: server.vaultId, state: server.state }, { vaultId: item.vaultId, state: itemState(item) }));
    if (missing) throw new FriendlyError(t("You don't have permission to do that in {vault} (needs “{label}”).", { vault: `“${missing.vaultName}”`, label: missing.label }));
    const e = await encryptItem(key, item);
    const base = !queued && prev && prev.version > 0 ? await baseOf(prev, key) : null;
    let entries: OutboxEntry[];
    try {
      entries = await updateOutbox(me.id, (es) => queueChange(es, { itemId: item.id, vaultId: item.vaultId, ...e, fileIds: fileIdsFor(item), baseVersion: base ? prev!.version : (queued?.baseVersion ?? 0), base }));
    } catch {
      throw new FriendlyError(t("This change couldn't be kept on this device because its storage isn't available. Try again when OpenPassword is back online."));
    }
    const entry = entries.find((x) => x.itemId === item.id)!;
    const local: Item = { ...item, version: entry.baseVersion };
    if (get().ring === ring) {
      pendingCache.set(item.id, { seq: entry.seq, item: local });
      set((s) => ({ items: { ...s.items, [item.id]: local }, unsynced: { ...s.unsynced, [item.id]: true } }));
    }
    return local;
  });
}

/** Stops waiting to sync an item's change (it was deleted permanently or moved, online). */
function forgetPending(id: string): Promise<void> {
  const me = get().me;
  if (!me || !get().unsynced[id]) return Promise.resolve();
  return serial(async () => {
    await updateOutbox(me.id, (es) => es.filter((e) => e.itemId !== id)).catch(() => {});
    pendingCache.delete(id);
    set((s) => {
      const unsynced = { ...s.unsynced };
      delete unsynced[id];
      return { unsynced };
    });
  });
}

const outboxIO = (): OutboxIO => ({
  put: (id, body) => api.putItem(id, body),
  open: async (rec) => decryptItem(keyFor(rec.vaultId), rec),
  seal: async (item) => encryptItem(keyFor(item.vaultId), item),
  copyTitle: (title) => t("{title} (conflicted copy)", { title: title || t("Untitled") }),
});

/** Updates the queue and what's shown after one replayed change. */
async function applyOutcome(userId: string, ring: KeyRing, o: ReplayOutcome) {
  const id = o.entry.itemId;
  const server = o.kind === "saved" || o.kind === "merged" || o.kind === "copied" ? o.record : null;
  const entries = await updateOutbox(userId, (es) => (server ? settleEntry(es, o.entry, server) : dropEntry(es, o.entry)));
  // refused: show the item as the server has it again (a new item: gone)
  let restored: Item | null = null;
  if (o.kind === "refused" && o.entry.base) {
    const key = ring.vaultKeys.get(o.entry.base.vaultId);
    if (key) restored = await decryptItem(key, { ...recordOfEntry(o.entry), ...o.entry.base }).catch(() => null);
  }
  if (get().ring !== ring) return;
  // a newer change to the item was queued meanwhile (another tab): that one is shown and still waits
  const newer = entries.some((e) => e.itemId === id);
  if (!newer) pendingCache.delete(id);
  set((s) => {
    const items = { ...s.items };
    const unsynced = { ...s.unsynced };
    if (!newer) {
      delete unsynced[id];
      if (o.kind === "saved" || o.kind === "merged" || (o.kind === "copied" && o.item)) items[id] = o.item!;
      else if (o.kind === "refused" && restored) items[id] = restored;
      else if (o.kind !== "copied") delete items[id];
    }
    if (o.kind === "copied" || o.kind === "recreated") items[o.copy.id] = o.copy;
    return { items, unsynced };
  });
}

/** Tells the person what happened to a change that didn't simply save. */
function announce(o: ReplayOutcome) {
  const show = (id: string) => ({ label: t("Show"), onClick: () => navigate({ itemId: id }) });
  const name = (i: Item | null | undefined) => i?.title || t("Untitled");
  switch (o.kind) {
    case "merged":
      if (o.overridden.length) toast(t("“{title}” was moved to or from the Archive or Recently Deleted on another device. Your other changes were kept, and it stays where that device put it.", { title: name(o.item) }), { icon: "info", ms: 10_000, action: show(o.item.id) });
      else toast(t("“{title}” was also changed on another device. Both changes were kept.", { title: name(o.item) }), { icon: "info", ms: 8000 });
      break;
    case "copied":
      toast(t("“{title}” was changed on another device while you were offline. Both versions were kept: yours is saved as “{copy}”.", { title: name(o.item ?? o.copy), copy: o.copy.title }), { icon: "info", ms: 20_000, action: show(o.copy.id) });
      break;
    case "recreated":
      toast(t("“{title}” was deleted on another device while you were offline. Your changes were saved as a new item.", { title: name(o.copy) }), { icon: "info", ms: 20_000, action: show(o.copy.id) });
      break;
    case "refused": {
      const reason = o.error instanceof ApiError || o.error instanceof FriendlyError ? o.error.message : t("Something went wrong. Try again.");
      toast(t("Your offline change to “{title}” couldn't be saved: {reason}", { title: name(o.local), reason }), { icon: "error", ms: 20_000 });
      break;
    }
  }
}

class LockedMeanwhile extends Error {}

/**
 * Sends the changes made offline, oldest first (core/outbox.ts replayOutbox), updating the queue after each one so
 * an interrupted replay picks up where it stopped. One tab at a time (Web Locks); throws what stopped it.
 */
function flushOutbox(ring: KeyRing): Promise<void> {
  const me = get().me;
  if (!me) return Promise.resolve();
  const run = async () => {
    const entries = await loadOutbox(me.id);
    if (!entries.length) return;
    let synced = 0;
    const { stopped } = await replayOutbox(entries, outboxIO(), async (o) => {
      if (get().ring !== ring) throw new LockedMeanwhile();
      await serial(() => applyOutcome(me.id, ring, o));
      if (o.kind === "saved") synced++;
      announce(o);
    });
    if (synced) toast(tn("{count} change made offline was synced", "{count} changes made offline were synced", synced));
    if (stopped) throw stopped;
  };
  const locks = typeof navigator !== "undefined" ? navigator.locks : undefined;
  const p: Promise<void> = (locks ? locks.request(`opw-outbox:${me.id}`, run).then(() => undefined) : run())
    .catch((e: unknown) => {
      if (!(e instanceof LockedMeanwhile)) throw e;
    })
    .finally(() => {
      if (flushing === p) flushing = null;
    });
  flushing = p;
  return p;
}

// ───────────────────────────── items ─────────────────────────────

export class ConflictError extends FriendlyError {}

const keyFor = (vaultId: string) => {
  const key = get().ring?.vaultKeys.get(vaultId);
  if (!key) throw new FriendlyError(t("You don't have access to that vault"));
  return key;
};

/**
 * Encrypts and saves an item. Optimistic: the local copy updates immediately and rolls back on failure. Sends the
 * attachments it uses so the server deletes them with it; `import` marks a save as part of an import.
 * Offline (or when the connection drops during the save), the change is kept on this device and synced later
 * (queueSave); so is a change to an item whose earlier offline change hasn't been sent yet, to keep their order.
 */
export async function saveItem(item: Item, opts: { import?: boolean } = {}): Promise<Item> {
  const key = keyFor(item.vaultId);
  const pending = () => !!get().unsynced[item.id];
  if (flushing && pending()) await flushing.catch(() => {});
  // online, with an earlier change to this item still queued and no queue to add to (e.g. unlocked with a passkey):
  // send the queue first
  if (!get().offline && pending() && !canQueue()) await sync();
  const prev = get().items[item.id];
  if (get().offline || (pending() && canQueue())) {
    const saved = await queueSave(item, prev, key, opts);
    if (!get().offline) syncSoon();
    return saved;
  }
  set((s) => ({ items: { ...s.items, [item.id]: item } }));
  const rollback = () =>
    set((s) => {
      const items = { ...s.items };
      if (prev) items[item.id] = prev;
      else delete items[item.id];
      return { items };
    });
  try {
    const e = await encryptItem(key, item);
    const rec = await api.putItem(item.id, { vaultId: item.vaultId, ...e, baseVersion: prev?.version ?? item.version, fileIds: fileIdsFor(item), ...(opts.import ? { import: true } : {}) });
    const saved = { ...item, version: rec.version };
    set((s) => ({ items: { ...s.items, [item.id]: saved } }));
    if (pending()) await forgetPending(item.id); // this save was made on top of the queued change, so it includes it
    syncSoon(); // picks up the saved record, which keeps the offline copy current
    return saved;
  } catch (e) {
    if (isUnreachable(e) && canQueue() && !opts.import) {
      // The connection dropped: keep the change on this device like any change made offline. (If the server did
      // save it before the answer was lost, the replay notices it has it already.)
      if (get().ring) set({ offline: true, syncError: t("Can't reach the server") });
      try {
        return await queueSave(item, prev, key, opts);
      } catch (q) {
        rollback();
        throw q;
      }
    }
    rollback();
    if (e instanceof ApiError && e.status === 409) {
      const current = (e.data as { current?: ItemRecord })?.current;
      if (current) {
        try {
          const fresh = await decryptItem(key, current);
          set((s) => ({ items: { ...s.items, [fresh.id]: fresh } }));
        } catch {
          /* ignore */
        }
      }
      throw new ConflictError(t("This item was changed on another device. The latest version has been loaded — make your changes again."));
    }
    friendly(e);
  }
}

export async function updateItems(ids: string[], fn: (i: Item) => Item) {
  const results = await Promise.allSettled(
    ids.map((id) => {
      const it = get().items[id];
      return it ? saveItem({ ...fn(it), updatedAt: Date.now(), updatedBy: get().me?.id }) : Promise.resolve(null);
    }),
  );
  const failed = results.find((r) => r.status === "rejected") as PromiseRejectedResult | undefined;
  if (failed) throw failed.reason;
}

export const trashItems = (ids: string[]) => updateItems(ids, (i) => ({ ...i, trashedAt: Date.now() }));
export const restoreItems = (ids: string[]) => updateItems(ids, (i) => ({ ...i, trashedAt: null, archivedAt: null }));
export const archiveItems = (ids: string[]) => updateItems(ids, (i) => ({ ...i, archivedAt: Date.now(), trashedAt: null }));
export const setFavorite = (ids: string[], favorite: boolean) => updateItems(ids, (i) => ({ ...i, favorite }));

/**
 * Deletes items for good. The server deletes their attachments too (unless a copy of an item still uses them).
 * Needs the server: offline, a change made elsewhere meanwhile couldn't be checked first.
 */
export async function deleteItemsPermanently(ids: string[]) {
  requireServer("deletePermanently");
  if (flushing) await flushing.catch(() => {});
  for (const id of ids) {
    const it = get().items[id];
    if (!it) continue;
    await api.deleteItem(id);
    await forgetPending(id);
    set((s) => {
      const items = { ...s.items };
      delete items[id];
      return { items };
    });
  }
}

/** Deletes everything in Recently Deleted that I'm allowed to delete (Delete items in its vault). */
export async function emptyTrash() {
  const deletable = new Set(get().vaults.filter((v) => vaultCan(v, "delete_items")).map((v) => v.id));
  await deleteItemsPermanently(Object.values(get().items).filter((i) => i.trashedAt && deletable.has(i.vaultId)).map((i) => i.id));
}

/** Move (or copy) items to another vault. Attachments are re-encrypted with the destination vault's key. Needs the server. */
export async function moveItems(ids: string[], toVaultId: string, mode: "move" | "copy" = "move") {
  requireServer("move");
  if (flushing) await flushing.catch(() => {});
  const toKey = keyFor(toVaultId);
  for (const id of ids) {
    const it = get().items[id];
    if (!it || (it.vaultId === toVaultId && mode === "move")) continue;
    const fromKey = keyFor(it.vaultId);
    const copyId = newId();
    const sections = await Promise.all(
      it.sections.map(async (s) => ({
        ...s,
        fields: await Promise.all(
          s.fields.map(async (f) => {
            if (!f.file) return f;
            const bytes = await decryptFile(fromKey, await api.downloadFile(f.file.fileId), f.file);
            const up = await api.uploadFile(toVaultId, await encryptFile(toKey, bytes), copyId);
            return { ...f, file: { ...f.file, fileId: up.id } };
          }),
        ),
      })),
    );
    const now = Date.now();
    if (mode === "copy") {
      await saveItem({ ...it, sections, id: copyId, vaultId: toVaultId, version: 0, history: [], shares: [], createdAt: now, updatedAt: now });
    } else {
      // History stays behind: its attachments are encrypted with the old vault's key (and go with the old item).
      await saveItem({ ...it, sections, id: copyId, vaultId: toVaultId, version: 0, history: [], updatedAt: now });
      await api.deleteItem(it.id);
      await forgetPending(it.id); // its change (if one was still waiting) went with the move
      set((s) => {
        const items = { ...s.items };
        delete items[it.id];
        return { items };
      });
    }
  }
}

// ───────────────────────────── attachments ─────────────────────────────

/** Encrypts and uploads an attachment for item `itemId` (so the server deletes it with the item). */
export async function uploadAttachment(vaultId: string, file: File, itemId?: string): Promise<FileRef> {
  requireServer("attach");
  const key = keyFor(vaultId);
  if (file.size > 50 * 1024 * 1024) throw new FriendlyError(t("Files can be up to 50 MB"));
  const bytes = new Uint8Array(await file.arrayBuffer());
  try {
    const { id } = await api.uploadFile(vaultId, await encryptFile(key, bytes), itemId);
    return { fileId: id, name: file.name, size: file.size, mime: file.type || "application/octet-stream", sha256: await fileDigest(bytes) };
  } catch (e) {
    if (e instanceof ApiError && e.code === "quota_exceeded") {
      throw new FriendlyError(t("{message} Settings → Account shows what's using your storage.", { message: e.message }));
    }
    friendly(e);
  }
}

export async function downloadAttachment(vaultId: string, ref: FileRef): Promise<Blob> {
  const key = keyFor(vaultId);
  try {
    const bytes = await decryptFile(key, await api.downloadFile(ref.fileId), ref);
    return new Blob([bytes], { type: ref.mime });
  } catch (e) {
    friendly(e);
  }
}

export async function saveAttachment(vaultId: string, ref: FileRef) {
  const blob = await downloadAttachment(vaultId, ref);
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = ref.name;
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 10_000);
}

// ───────────────────────────── vaults ─────────────────────────────

const truster = () => ({ userId: get().me!.id, keys: get().keys! });

const recoveryKeyFor = (publicKey: PublicKeyJwk) =>
  trustedPublicKey(truster(), pinSubject.recovery(get().account!.id), t("Your account's recovery key"), publicKey);

// Vaults the recovery key can't open yet are wrapped to it in the background, so a key that changed is asked about
// once per key, not on every sync.
const refusedRecoveryKeys = new Set<string>();
async function addTrustedRecoveryWraps(ring: KeyRing, vaultIds: string[], publicKey: PublicKeyJwk) {
  if (refusedRecoveryKeys.has(publicKey.pub)) return;
  try {
    await recoveryKeyFor(publicKey);
  } catch {
    refusedRecoveryKeys.add(publicKey.pub);
    return;
  }
  await addRecoveryWraps(api, ring, vaultIds, publicKey);
}

export async function createVault(attrs: VaultAttrs, type: VaultType = "shared"): Promise<string> {
  requireServer("vaults");
  const keys = get().keys!;
  const rp = get().recoveryPublicKey;
  const v = await newVaultRecord(attrs, type, keys.publicKey, rp ? await recoveryKeyFor(rp) : null);
  try {
    await api.createVault(v.record);
  } catch (e) {
    friendly(e);
  }
  get().ring!.vaultKeys.set(v.record.id, v.key);
  await sync();
  return v.record.id;
}

export async function updateVault(id: string, attrs: VaultAttrs) {
  requireServer("vaults");
  try {
    await api.updateVault(id, { encAttrs: await encryptJSON(keyFor(id), attrs, vaultAad(id)) });
  } catch (e) {
    friendly(e);
  }
  set((s) => ({ vaults: s.vaults.map((v) => (v.id === id ? { ...v, ...attrs } : v)) }));
}

export async function setVaultTravelSafe(id: string, travelSafe: boolean) {
  requireServer("vaults");
  try {
    await api.updateVault(id, { travelSafe });
  } catch (e) {
    friendly(e);
  }
  set((s) => ({ vaults: s.vaults.map((v) => (v.id === id ? { ...v, travelSafe } : v)) }));
}

export async function deleteVault(id: string) {
  requireServer("vaults");
  try {
    await api.deleteVault(id);
  } catch (e) {
    friendly(e);
  }
  await sync(true);
}

/** Gives a person access (or changes it): `permissions` is a PERM bitmask, or one of the earlier levels. */
export async function grantVault(vaultId: string, member: Pick<MemberInfo, "id" | "publicKey"> & { name?: string }, permission: VaultPermission | number) {
  requireServer("vaults");
  const key = get().ring?.vaultKeys.get(vaultId);
  if (!key || !member.publicKey) throw new FriendlyError(t("Can't share this vault with that person yet"));
  const publicKey = await trustedPublicKey(truster(), pinSubject.user(member.id), member.name ?? t("This person"), member.publicKey);
  try {
    await api.grantVault(vaultId, { userId: member.id, ...grantOf(permission), encVaultKey: await wrapVaultKey(key, publicKey) });
  } catch (e) {
    friendly(e);
  }
  await sync();
}

export async function revokeVault(vaultId: string, userId: string) {
  requireServer("vaults");
  try {
    await api.revokeVault(vaultId, userId);
  } catch (e) {
    friendly(e);
  }
  await sync(userId === get().me?.id);
}

export async function grantVaultGroup(vaultId: string, group: { id: string; publicKey: PublicKeyJwk; name?: string }, permission: VaultPermission | number) {
  requireServer("vaults");
  const key = get().ring?.vaultKeys.get(vaultId);
  if (!key) throw new FriendlyError(t("You don't have access to that vault"));
  const publicKey = await trustedPublicKey(truster(), pinSubject.group(group.id), group.name ? t("the {name} group", { name: group.name }) : t("this group"), group.publicKey);
  try {
    await api.grantVaultGroup(vaultId, { groupId: group.id, ...grantOf(permission), encVaultKey: await wrapVaultKey(key, publicKey) });
  } catch (e) {
    friendly(e);
  }
  await sync();
}

export async function revokeVaultGroup(vaultId: string, groupId: string) {
  requireServer("vaults");
  try {
    await api.revokeVaultGroup(vaultId, groupId);
  } catch (e) {
    friendly(e);
  }
  await sync(true);
}

/** A grant's permissions as the API takes them: the bitmask, plus the closest earlier level for older servers. */
export const grantOf = (p: VaultPermission | number) =>
  typeof p === "number" ? { permissions: p, permission: legacyPermission(p) } : { permissions: fromLegacyPermission(p), permission: p };

/** Wrap a vault key for someone else (used by the admin console when confirming people). */
export async function wrapVaultKeyFor(vaultId: string, person: Pick<MemberInfo, "id" | "name" | "publicKey">): Promise<string | null> {
  const key = get().ring?.vaultKeys.get(vaultId);
  if (!key || !person.publicKey) return null;
  return wrapVaultKey(key, await trustedPublicKey(truster(), pinSubject.user(person.id), person.name, person.publicKey));
}

export async function decryptVaultAttrs(id: string, encAttrs: VaultRecord["encAttrs"], encVaultKey: string | null): Promise<VaultAttrs | null> {
  const ring = get().ring;
  if (!ring) return null;
  try {
    const key = ring.vaultKeys.get(id) ?? (encVaultKey ? await ring.vaultKey({ id, encVaultKey }) : null);
    return key ? await decryptJSON<VaultAttrs>(key, encAttrs, vaultAad(id)) : null;
  } catch {
    return null;
  }
}

// ───────────────────────────── tags ─────────────────────────────

export async function renameTag(from: string, to: string) {
  const ids = Object.values(get().items).filter((i) => i.tags.some((t_) => t_ === from || t_.startsWith(from + "/"))).map((i) => i.id);
  await updateItems(ids, (i) => renameTagInItem(i, from, to.trim()));
}

export async function deleteTag(path: string) {
  const ids = Object.values(get().items).filter((i) => i.tags.some((t_) => t_ === path || t_.startsWith(path + "/"))).map((i) => i.id);
  await updateItems(ids, (i) => ({ ...i, tags: i.tags.filter((t_) => t_ !== path && !t_.startsWith(path + "/")) }));
}

// ───────────────────────────── sharing ─────────────────────────────

export interface ShareOptions {
  expiresInMs: number;
  oneTime: boolean;
  emails: string[];
}

/**
 * Create a share link (format 2): /share#{secret}. The share id, its retrieval token and the key that encrypts the
 * item snapshot are all derived from the secret, which only exists in the link's #fragment; the server stores the
 * token's hash, so the link's id alone can't fetch the item or use up a one-time link.
 */
export async function shareItem(item: Item, o: ShareOptions): Promise<string> {
  requireServer("share");
  const share = await createShareSecret();
  const snapshot = {
    title: item.title,
    category: item.category,
    sections: item.sections.map((s) => ({ ...s, fields: s.fields.filter((f) => f.type !== "file" && f.type !== "reference" && f.type !== "passkey") })),
    websites: item.websites,
    notes: item.notes,
  };
  const { id } = share;
  const expiresAt = Date.now() + o.expiresInMs;
  reportUsage(item, "share");
  try {
    await api.createShare({ id, vaultId: item.vaultId, itemId: item.id, enc: await encryptJSON(share.key, snapshot, `share:${id}`), expiresAt, oneTime: o.oneTime, emails: o.emails, tokenHash: share.tokenHash });
  } catch (e) {
    friendly(e);
  }
  const meta: ShareMeta = { id, createdAt: Date.now(), expiresAt, oneTime: o.oneTime, key: share.secret, emails: o.emails, v: 2 };
  const current = get().items[item.id] ?? item;
  await saveItem({ ...current, shares: addShare(current.shares, meta) });
  return shareUrl(meta);
}

/** Format 2: /share#{secret} (nothing about the share in the path). Format 1 (older links): /share/{id}#{key}. */
export const shareUrl = (m: Pick<ShareMeta, "id" | "key" | "v">) => (m.v === 2 ? `${window.location.origin}/share#${m.key}` : `${window.location.origin}/share/${m.id}#${m.key}`);

export async function revokeShare(item: Item, shareId: string) {
  requireServer("share");
  try {
    await api.revokeShare(shareId);
  } catch (e) {
    friendly(e);
  }
  const current = get().items[item.id] ?? item;
  await saveItem({ ...current, shares: endShares(current.shares, [shareId]) });
}

// ───────────────────────────── account ─────────────────────────────

/** Checks the account password locally by unwrapping the keyset (no new session). */
export async function checkPassword(password: string): Promise<boolean> {
  const k = activeKnown();
  if (!k || k.authMethod === "sso") return false;
  try {
    const st = await api.srpStart(k.email);
    const { encKey } = await deriveKeys(password, k.secretKey, k.email, st.salt, st.iterations);
    await unlockKeyset(encKey, (await api.me()).keyset);
    return true;
  } catch {
    return false;
  }
}

/** A fresh SRP proof with the account password, for sensitive changes. */
export async function proveIdentity(password: string) {
  const k = activeKnown()!;
  if (k.authMethod !== "sso" && !k.secretKey) throw new FriendlyError(t(NO_SECRET_KEY));
  try {
    return await srpAuthenticate(api, { email: k.email, secretKey: k.secretKey, password });
  } catch (e) {
    friendly(e);
  }
}

export async function changePassword(current: string, next: string) {
  const k = activeKnown()!;
  try {
    const a = await proveIdentity(current);
    const fresh = await passwordMaterial(k.email, next, k.secretKey);
    const me = await api.me();
    let encSymKey;
    try {
      encSymKey = await rewrapSymKey(a.encKey, fresh.encKey, me.keyset);
    } catch {
      throw new FriendlyError(t("Your current password is incorrect."));
    }
    const r = await api.changePassword({ proof: a.proof, salt: fresh.salt, iterations: fresh.iterations, verifier: fresh.verifier, encSymKey });
    if (r?.credentialStamp) remember({ ...k, stamp: r.credentialStamp });
    forgetDesktopUnlock(me.user.id); // desktop app: Touch ID unlock is set up again after a password change
    if (copyCtx && copyCtx.userId === me.user.id) {
      copyCtx.kdf = { salt: fresh.salt, iterations: fresh.iterations };
      copyCtx.keyset = { ...me.keyset, encSymKey };
      persistCopy();
    }
  } catch (e) {
    friendly(e);
  }
}

/**
 * Replaces the Secret Key (lost device or Emergency Kit): a new Secret Key made here, a new salt and SRP verifier, and
 * the account key re-wrapped with the new unlock key. Every other device is signed out and told the Secret Key changed;
 * they need the new Emergency Kit. Returns the new Secret Key (show the new Emergency Kit right away).
 */
export async function regenerateSecretKey(password: string): Promise<string> {
  const k = activeKnown()!;
  try {
    const a = await proveIdentity(password);
    const secretKey = generateSecretKey();
    const fresh = await passwordMaterial(k.email, password, secretKey);
    const me = await api.me();
    let encSymKey;
    try {
      encSymKey = await rewrapSymKey(a.encKey, fresh.encKey, me.keyset);
    } catch {
      throw new FriendlyError(t("Your password is incorrect."));
    }
    const r = await api.regenerateSecretKey({ proof: a.proof, salt: fresh.salt, iterations: fresh.iterations, verifier: fresh.verifier, encSymKey });
    remember({ ...k, secretKey, stamp: r.credentialStamp, lastUsed: Date.now() });
    // desktop app: the account key is unchanged, but its stored unlock is tied to the old details
    forgetDesktopUnlock(me.user.id);
    if (copyCtx && copyCtx.userId === me.user.id) {
      copyCtx.kdf = { salt: fresh.salt, iterations: fresh.iterations };
      copyCtx.keyset = { ...me.keyset, encSymKey };
      persistCopy();
    }
    return secretKey;
  } catch (e) {
    friendly(e);
  }
}

/** This device set new credentials without typing the old password (reset with a passkey): keep them. */
export function adoptCredentials(secretKey: string, stamp: string, kdf: { salt: string; iterations: number }, encSymKey: EncBlob) {
  const k = activeKnown()!;
  const me = get().me!;
  remember({ ...k, secretKey, stamp, lastUsed: Date.now() });
  forgetDesktopUnlock(me.id);
  if (copyCtx && copyCtx.userId === me.id) {
    copyCtx.kdf = kdf;
    copyCtx.keyset = { ...copyCtx.keyset, encSymKey };
    persistCopy();
  }
}

export async function updateProfile(patch: { name?: string; avatarColor?: string }) {
  try {
    const me = await api.updateMe(patch);
    set({ me });
    const k = activeKnown();
    if (k) remember({ ...k, name: me.name, avatarColor: me.avatarColor });
  } catch (e) {
    friendly(e);
  }
}

/** What turning Travel Mode off asks for: the account password and, when two-factor is on, a code. */
export interface TravelOffAuth {
  password?: string;
  otp?: string;
  /** confirm with a security key instead of a code */
  securityKey?: boolean;
  /** a finished Duo prompt, when the account requires Duo */
  duo?: string;
}

/**
 * Turns Travel Mode on or off for me. Turning it off needs a fresh sign-in in the same request (the server checks
 * an SRP proof made from the password typed now and the two-factor code), so an unlocked app isn't enough; single
 * sign-on accounts need a session that signed in moments ago.
 */
export async function setTravelMode(on: boolean, auth: TravelOffAuth = {}) {
  try {
    let fresh = {};
    if (!on && activeKnown()?.authMethod !== "sso") {
      const proof = (await proveIdentity(auth.password ?? "")).proof;
      if (auth.duo) fresh = { proof, duo: auth.duo };
      else if (auth.securityKey) {
        const { getAssertion } = await import("./webauthn");
        fresh = { proof, webauthn: await getAssertion(await api.travelSecurityKeyOptions()) };
      } else fresh = { proof, ...(auth.otp ? { otp: auth.otp.replace(/\s/g, "") } : {}) };
    }
    const me = await api.updateMe({ travelMode: on, ...fresh });
    if (on && !get().travelMode) travelModeStarted();
    set({ me, travelMode: on });
  } catch (e) {
    friendly(e);
  }
  await sync(true);
}

/**
 * Travel Mode just turned on (here or on another device): the hidden vaults' keys and items are already gone from
 * memory and from the offline copy (applySync / mergeSyncRecords). Cached website logos are still in the browser's
 * HTTP cache and name the sites in those vaults, so empty it too.
 */
function travelModeStarted() {
  void api.clearHttpCache().catch(() => {});
}

export async function deleteAccount(password: string) {
  const k = activeKnown();
  try {
    const proof = k?.authMethod === "sso" ? undefined : (await proveIdentity(password)).proof;
    await api.deleteMe(proof as never);
  } catch (e) {
    friendly(e);
  }
  const email = get().activeEmail;
  lockLocal();
  if (email) forgetAccount(email);
}

export async function importItems(items: Item[]) {
  requireServer("import");
  let ok = 0;
  for (const it of items) {
    try {
      await saveItem(it, { import: true });
      ok++;
    } catch {
      /* keep going */
    }
  }
  return ok;
}

export const personalVault = () => get().vaults.find((v) => v.type === "personal") ?? get().vaults.find((v) => vaultCan(v, "create_items")) ?? get().vaults[0];
/**
 * Can I edit items in this vault (Edit items; offline, only when changes can be kept on this device)? See
 * lib/vault-model.ts for the others.
 */
export const canEdit = (vaultId: string) => {
  if (get().offline && !get().offlineEdits) return false; // read-only until the server is reachable again
  return vaultCan(get().vaults.find((x) => x.id === vaultId), "edit_items");
};

/** What can't be done offline, and why (item changes can: they're kept on the device and synced later). */
const NEEDS_SERVER = {
  deletePermanently: msg("Deleting items permanently needs a connection to the server."),
  move: msg("Moving items to another vault needs a connection to the server."),
  attach: msg("Adding attachments needs a connection to the server."),
  share: msg("Sharing needs a connection to the server."),
  import: msg("Importing needs a connection to the server."),
  vaults: msg("Managing vaults needs a connection to the server."),
} as const;
export type ServerAction = keyof typeof NEEDS_SERVER;

/** Why this can't be done right now (offline: it needs the server), or null. */
export const needsServer = (what: ServerAction): string | null => (get().offline ? t(NEEDS_SERVER[what]) : null);
/** Reactive `needsServer` for components. */
export const useNeedsServer = (what: ServerAction): string | null => useVault((s) => (s.offline ? t(NEEDS_SERVER[what]) : null));

function requireServer(what: ServerAction) {
  const why = needsServer(what);
  if (why) throw new FriendlyError(why);
}

/**
 * The admin console is another route: without the server, loading it becomes a full page reload that would lock the
 * open vault. Returns false (and why) instead of navigating there.
 */
export function canOpenAdmin(): string | null {
  return useVault.getState().offline ? t("The admin console needs a connection to the server.") : null;
}
