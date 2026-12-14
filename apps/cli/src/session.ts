/**
 * The unlocked account a command works with: opened from a user session (see store.ts) or a service account
 * token, then brought up to date with a delta sync. When the server can't be reached, the encrypted offline
 * copy is used instead and the context is read-only: every change fails with exit code 5 and nothing is saved.
 */
import {
  ApiError,
  KeyRing,
  MfaRequiredError,
  OFFLINE_COPY_VERSION,
  applySync,
  decryptJSON,
  encryptItem,
  encryptJSON,
  fromB64,
  importAesKey,
  login,
  mergeSyncRecords,
  rawSymKey,
  syncChangesRecords,
  toB64,
  unlockKeysetWithSymKey,
  type AccountInfo,
  type ApiClient,
  type Field,
  type Item,
  type ItemUsageAction,
  type ItemUsageField,
  type ItemRecord,
  type Keyset,
  type OfflineRecords,
  type Policies,
  type PublicKeyJwk,
  type SyncResponse,
  type UnlockedKeyset,
  type UserInfo,
  type Vault,
  itemFileIds,
  itemState,
  missingPermission,
  permissionsForSave,
} from "@openpassword/core";
import { createHash, hkdfSync } from "node:crypto";
import { parseServiceToken } from "@openpassword/sdk/auth";
import { UsageReporter, referenceUsage, usageSender } from "@openpassword/sdk/usage";
import { DesktopSessionEnded, desktopSessionError, openAnySession } from "./desktop.ts";
import { CliError, EXIT, authError, offlineError } from "./errors.ts";
import { configPath, readJson, removeFile, writeJson } from "./files.ts";
import { keychain, keychainAccount } from "./keychain.ts";
import { apiFailure, deviceName, newApi, unreachable } from "./net.ts";
import { VERSION } from "./version.ts";
import { relTime, warn } from "./output.ts";
import {
  type AccountEntry,
  accountLabel,
  forgetAccount,
  loadConfig,
  lockSession,
  pickAccount,
  readCopy,
  readSession,
  removeCopy,
  removeSession,
  saveConfig,
  sessionEnvVar,
  sessionExpiry,
  sessionSecret,
  writeCopy,
  writeSession,
  type SessionFile,
} from "./store.ts";

export interface GlobalOptions {
  account?: string;
  /** don't contact the server: read the offline copy */
  offline: boolean;
}

export const signinHint = (a?: AccountEntry | null) => (a ? `Run: eval $(opw signin --account ${a.shorthand})` : "Run: eval $(opw signin)");

const reporters = new Set<UsageReporter>();
/** Sends the item usage reports still waiting (main.ts, after the command). Never throws; waits under a second. */
export const flushUsage = () => Promise.all([...reporters].map((r) => r.flush())).then(() => {});

/** Runs applySync without its console warnings; reports how many vaults/items couldn't be opened. */
async function quietApply(ring: KeyRing, r: SyncResponse) {
  const warnFn = console.warn;
  let failed = 0;
  console.warn = () => void failed++;
  try {
    return { state: await applySync(ring, r, {}, true), failed };
  } finally {
    console.warn = warnFn;
  }
}

export class Ctx {
  kind: "user" | "service";
  acct: AccountEntry | null;
  server: string;
  api: ApiClient | null;
  keys: UnlockedKeyset;
  ring: KeyRing;
  user: UserInfo;
  accountInfo: AccountInfo;
  policies: Policies | null;
  keyset: Keyset;
  kdf: { salt: string; iterations: number } | null;
  records: OfflineRecords | null = null;
  recoveryPublicKey: PublicKeyJwk | null = null;
  vaults: Vault[] = [];
  items: Record<string, Item> = {};
  offline = false;
  offlineWarned = false;
  /** synced with the server during this command */
  synced = false;
  lastSyncedAt: number | null = null;
  session: SessionFile | null = null;
  sessionSource: "env" | "keychain" | "token" | null = null;

  constructor(o: {
    kind: "user" | "service";
    acct: AccountEntry | null;
    server: string;
    api: ApiClient | null;
    keys: UnlockedKeyset;
    user: UserInfo;
    accountInfo: AccountInfo;
    policies: Policies | null;
    keyset: Keyset;
    kdf: { salt: string; iterations: number } | null;
  }) {
    this.kind = o.kind;
    this.acct = o.acct;
    this.server = o.server;
    this.api = o.api;
    this.keys = o.keys;
    this.ring = new KeyRing(o.keys);
    this.user = o.user;
    this.accountInfo = o.accountInfo;
    this.policies = o.policies;
    this.keyset = o.keyset;
    this.kdf = o.kdf;
  }

  /** Delta sync (or full). Offline: keeps what we have and marks the context read-only. */
  async sync(full = false): Promise<"ok" | "offline"> {
    if (!this.api) {
      this.goOffline("This session was opened offline (the server couldn't be reached at sign-in).");
      return "offline";
    }
    let r: SyncResponse;
    try {
      r = await this.api.sync(full || !this.records ? undefined : this.records.serverTime || undefined);
    } catch (e) {
      if (e instanceof ApiError && e.status === 401) await this.sessionEnded(e);
      if (unreachable(e)) {
        if (!this.records) throw offlineError(`Can't reach the server at ${this.server}, and there's no offline copy on this computer yet.`, "Try again when you're online.");
        this.goOffline(`Can't reach the server at ${this.server}.`);
        return "offline";
      }
      throw apiFailure(e, this.server);
    }
    const prev = this.records;
    const isFull = full || !prev;
    const changed = syncChangesRecords(prev, r, isFull);
    this.records = mergeSyncRecords(prev, r, isFull);
    this.recoveryPublicKey = r.recoveryPublicKey;
    this.lastSyncedAt = Date.now();
    this.offline = false;
    this.synced = true;
    if (changed) this.saveCopy();
    return "ok";
  }

  goOffline(reason: string) {
    this.offline = true;
    if (!this.offlineWarned) {
      this.offlineWarned = true;
      const when = this.lastSyncedAt ? ` (last synced ${relTime(this.lastSyncedAt)})` : "";
      warn(`${reason} Showing the offline copy${when}; changes can't be saved until you're back online.`);
    }
  }

  /**
   * The server rejected the session (signed out elsewhere, device removed, account suspended). When it says this device
   * was removed, or the Secret Key replaced / the account recovered elsewhere (`session_revoked`), everything kept for
   * the account here goes, including the saved Secret Key.
   */
  async sessionEnded(e?: ApiError): Promise<never> {
    if (this.kind === "service") {
      dropServiceCache();
      throw authError("The service account session was rejected by the server. The service account may have been deleted, or its token rotated or expired.");
    }
    if (this.acct) {
      removeSession(this.acct.userId);
      removeCopy(this.acct.userId);
      keychain()?.delete(keychainAccount.session(this.acct.userId));
      const d = (e?.data ?? {}) as { reason?: string; wipe?: boolean };
      if (e?.code === "session_revoked") {
        if (d.wipe || d.reason === "secret_key_changed" || d.reason === "recovered") {
          const cfg = loadConfig();
          const a = cfg.accounts.find((x) => x.userId === this.acct!.userId);
          if (a) {
            forgetAccount(cfg, a);
            saveConfig(cfg);
          }
          throw authError(e.message, `Sign in again with \`opw signin --email ${this.acct.email}\`${d.reason === "device_removed" ? "" : " and the Secret Key from your new Emergency Kit"}.`, d.reason ?? "session_revoked");
        }
        throw authError(e.message, signinHint(this.acct), d.reason ?? "session_revoked");
      }
    }
    throw authError("Your session ended: you signed out elsewhere, this device was removed, or your account was suspended.", signinHint(this.acct), "session_ended");
  }

  /** Decrypts vaults and items from the held records. */
  async decrypt() {
    if (!this.records) return;
    const { state, failed } = await quietApply(this.ring, { ...this.records, recoveryPublicKey: null });
    this.vaults = state.vaults;
    this.items = state.items;
    if (failed) warn(`${failed} vault(s) or item(s) couldn't be decrypted and are skipped.`);
  }

  saveCopy() {
    if (this.kind !== "user" || !this.acct || !this.records || !this.kdf) return;
    try {
      writeCopy({
        version: OFFLINE_COPY_VERSION,
        userId: this.user.id,
        email: this.acct.email,
        kdf: this.kdf,
        keyset: this.keyset,
        user: this.user,
        account: this.accountInfo,
        policies: this.policies,
        savedAt: Date.now(),
        ...this.records,
      });
    } catch (e) {
      warn(`Couldn't save the offline copy: ${(e as Error).message}`);
    }
  }

  requireOnline(): ApiClient {
    if (this.offline || !this.api) {
      if (!this.api) throw offlineError("This session was opened offline, so it can't save changes. Nothing was saved.", signinHint(this.acct) + " (when you're back online)");
      throw offlineError(`You're offline: OpenPassword can't reach ${this.server}, so it can't save changes. Nothing was saved.`, "Try again when you're back online.");
    }
    return this.api;
  }

  /** Runs an API call that changes something; maps errors (offline → exit 5, 401 → session ended). */
  async call<T>(fn: (api: ApiClient) => Promise<T>): Promise<T> {
    const api = this.requireOnline();
    try {
      return await fn(api);
    } catch (e) {
      if (e instanceof ApiError && e.status === 401) await this.sessionEnded(e);
      if (unreachable(e)) throw offlineError(`Can't reach the server at ${this.server}. Nothing was saved.`, "Try again when you're back online.");
      throw apiFailure(e, this.server);
    }
  }

  vaultKey(vaultId: string): CryptoKey {
    const key = this.ring.vaultKeys.get(vaultId);
    if (!key) throw new CliError("You don't have access to that vault.", { exit: EXIT.CONFLICT, code: "forbidden" });
    return key;
  }

  /**
   * Encrypts and saves an item; `baseVersion` is the version it was edited from (0 for a new item). Checks the
   * vault permissions the server will (create, edit, archive, delete, move, import) to explain a refusal up front.
   */
  async putItem(item: Item, baseVersion = item.version, opts: { import?: boolean } = {}): Promise<Item> {
    const prev = baseVersion ? this.items[item.id] : undefined;
    const missing = missingPermission(this.vaults, permissionsForSave(prev ? { vaultId: prev.vaultId, state: itemState(prev) } : null, { vaultId: item.vaultId, state: itemState(item) }, opts));
    if (missing) throw new CliError(`You don't have permission to do that in "${missing.vaultName}" (needs "${missing.label}").`, { exit: EXIT.CONFLICT, code: "forbidden" });
    const key = this.vaultKey(item.vaultId);
    const { enc, state, trashedAt } = await encryptItem(key, item);
    const rec = await this.call((api) => api.putItem(item.id, { vaultId: item.vaultId, enc, state, trashedAt, baseVersion, fileIds: itemFileIds(item), ...(opts.import ? { import: true } : {}) }));
    this.remember(rec);
    const saved = { ...item, version: rec.version };
    this.items[item.id] = saved;
    return saved;
  }

  /** Updates an item; when it changed on another device meanwhile (409), syncs and applies the change again. */
  async updateItem(id: string, mutate: (current: Item) => Item | Promise<Item>): Promise<Item> {
    for (let attempt = 0; ; attempt++) {
      const cur = this.items[id];
      if (!cur) throw new CliError("That item no longer exists.", { exit: EXIT.NOT_FOUND, code: "not_found" });
      try {
        return await this.putItem(await mutate(structuredClone(cur)), cur.version);
      } catch (e) {
        if (e instanceof CliError && e.code === "conflict" && attempt < 2) {
          await this.sync(false);
          await this.decrypt();
          continue;
        }
        throw e;
      }
    }
  }

  /** Puts a saved record into the held records, so the offline copy has it right away. */
  remember(rec: ItemRecord) {
    if (!this.records) return;
    const items = this.records.items.filter((i) => i.id !== rec.id);
    if (!rec.deleted) items.push(rec);
    this.records = { ...this.records, items };
    this.saveCopy();
  }

  forget(itemId: string) {
    delete this.items[itemId];
    if (this.records) {
      this.records = { ...this.records, items: this.records.items.filter((i) => i.id !== itemId) };
      this.saveCopy();
    }
  }

  private usage: UsageReporter | null = null;

  /**
   * Item usage for reports and the Events API: ids, the action and the kind of field, never names or values. Sent in the
   * background; nothing when offline or when the account doesn't report usage.
   */
  used(item: Pick<Item, "id" | "vaultId">, action: ItemUsageAction, field?: ItemUsageField) {
    const api = this.api;
    if (!api || this.offline || this.policies?.itemUsageReporting === false) return;
    this.usage ??= new UsageReporter(usageSender(this.server, () => api.token, { userAgent: `opw-cli/${VERSION}` }));
    reporters.add(this.usage);
    this.usage.record(item, action, field);
  }

  /** For resolveRef: reports each secret reference that was read. */
  usedReference(action: ItemUsageAction) {
    return (item: Item, field: Field | null, attribute: string, name: string) => {
      const kind = referenceUsage(field, attribute, name);
      if (kind) this.used(item, action, kind);
    };
  }

  /** Records that the session was used now (idle timeout). */
  touch() {
    if (!this.session) return;
    this.session.lastUsedAt = Date.now();
    try {
      writeSession(this.session);
    } catch {
      /* the next command will just find it a little older */
    }
  }
}

// ───────────────────────────── opening a context ─────────────────────────────

export interface OpenOptions {
  /** delta sync with the server first (default true; --offline skips it) */
  sync?: boolean;
  /** decrypt vaults and items (default true) */
  decrypt?: boolean;
  /** count this as using the session, which restarts the idle timeout (default true) */
  touch?: boolean;
}

export const serviceToken = () => process.env.OPENPASSWORD_SERVICE_ACCOUNT_TOKEN?.trim() || null;

export async function open(g: GlobalOptions, o: OpenOptions = {}): Promise<Ctx> {
  const sa = serviceToken();
  const ctx = sa && !g.account ? await openService(sa, g) : await openUser(g);
  if (g.offline) {
    // asked for: no warning, but still read-only
    ctx.offline = true;
    ctx.offlineWarned = true;
  }
  else if (o.sync !== false && !ctx.synced) await ctx.sync(false);
  if (!ctx.records) throw offlineError("There's no offline copy on this computer yet.", "Run a command while online first, or drop --offline.");
  if (o.decrypt !== false) await ctx.decrypt();
  if (o.touch !== false) ctx.touch();
  return ctx;
}

async function openUser(g: GlobalOptions): Promise<Ctx> {
  const cfg = loadConfig();
  const acct = pickAccount(cfg, g.account);
  if (!acct) throw authError("You're not signed in.", "Run: eval $(opw signin)", "not_signed_in");
  const s = readSession(acct.userId);
  if (!s?.unlocked) throw authError(`You're not signed in to ${accountLabel(acct)}.`, signinHint(acct), "not_signed_in");
  const sec = sessionSecret(acct);
  if (!sec)
    throw authError(
      `No session for ${accountLabel(acct)} in this shell (${sessionEnvVar(acct)} isn't set).`,
      `${signinHint(acct)}${acct.sessionStore === "env" ? "" : " --keychain"}`,
      "not_signed_in",
    );
  const why = sessionExpiry(s);
  if (why) {
    lockSession(s);
    const mins = Math.round(s.idleMs / 60_000);
    throw authError(
      why === "idle" ? `Your session expired after ${mins >= 1 ? `${mins} minute${mins === 1 ? "" : "s"}` : `${Math.round(s.idleMs / 1000)} seconds`} of inactivity.` : "Your session expired (sessions last at most 12 hours).",
      signinHint(acct),
      "session_expired",
    );
  }
  let payload;
  try {
    payload = await openAnySession(sec.secret, s);
  } catch (e) {
    if (e instanceof DesktopSessionEnded) {
      // the app locked or signed out: what could be unlocked here goes too
      if (e.revoked) lockSession(s);
      throw desktopSessionError(e, signinHint(acct));
    }
    throw authError(`This session is no longer valid: you signed out, or signed in again in another shell.`, signinHint(acct), "session_invalid");
  }
  const copy = readCopy(acct);
  const keyset = copy?.keyset ?? acct.keyset;
  let keys: UnlockedKeyset;
  try {
    keys = await unlockKeysetWithSymKey(fromB64(payload.symKey), keyset);
  } catch {
    throw authError("Couldn't unlock this session's keys.", signinHint(acct), "session_invalid");
  }
  const ctx = new Ctx({
    kind: "user",
    acct,
    server: acct.server,
    api: payload.token ? newApi(acct.server, payload.token) : null,
    keys,
    user: copy?.user ?? fallbackUser(acct),
    accountInfo: copy?.account ?? fallbackAccount(acct),
    policies: copy?.policies ?? null,
    keyset,
    kdf: copy?.kdf ?? acct.kdf,
  });
  if (copy) {
    ctx.records = { serverTime: copy.serverTime, vaults: copy.vaults, items: copy.items, travelMode: copy.travelMode };
    ctx.lastSyncedAt = copy.savedAt;
  }
  ctx.session = s;
  ctx.sessionSource = sec.source;
  return ctx;
}

function fallbackUser(a: AccountEntry): UserInfo {
  return { id: a.userId, accountId: a.accountId, email: a.email, name: a.userName, avatarColor: "#4f7cff", role: "member", state: "active", createdAt: 0, lastAuthAt: null, authMethod: "password", mfaEnabled: false, travelMode: false };
}
function fallbackAccount(a: AccountEntry): AccountInfo {
  return { id: a.accountId, name: a.accountName, type: "individual", domain: "", createdAt: 0 };
}

// ───────────────────────────── service accounts ─────────────────────────────

export { parseServiceToken, type ServiceToken } from "@openpassword/sdk/auth";

/**
 * Service account sessions are cached between commands (sign-in is rate limited, and a CI job may call opw many
 * times). The cache is encrypted with a key derived from the token itself, so it is useless without the token.
 * OPENPASSWORD_SERVICE_ACCOUNT_CACHE=0 turns it off.
 */
interface ServiceCache {
  v: 1;
  createdAt: number;
  lastUsedAt: number;
  enc: { iv: string; ct: string };
}
interface ServiceCachePayload {
  token: string;
  symKey: string;
  keyset: Keyset;
  user: UserInfo;
  account: AccountInfo;
}
const SA_CACHE_IDLE_MS = 30 * 60_000;
const SA_CACHE_MAX_MS = 8 * 3_600_000;
let activeServiceToken: string | null = null;

const cacheOn = () => !/^(0|false|no|off)$/i.test(process.env.OPENPASSWORD_SERVICE_ACCOUNT_CACHE ?? "");
const cachePath = (token: string) => configPath("sa-cache", `${createHash("sha256").update(token).digest("hex").slice(0, 32)}.json`);

async function cacheKey(token: string) {
  const raw = new Uint8Array(hkdfSync("sha256", Buffer.from(token, "utf8"), Buffer.from("opw-cli-sa-cache"), Buffer.from("v1"), 32));
  return importAesKey(raw);
}

export function dropServiceCache() {
  if (activeServiceToken) removeFile(cachePath(activeServiceToken));
}

async function readServiceCache(token: string): Promise<ServiceCachePayload | null> {
  if (!cacheOn()) return null;
  const c = readJson<ServiceCache>(cachePath(token));
  if (!c || c.v !== 1) return null;
  const now = Date.now();
  if (now - c.createdAt > SA_CACHE_MAX_MS || now - c.lastUsedAt > SA_CACHE_IDLE_MS) {
    // expired: end that server session too, then forget it
    try {
      const p = await decryptJSON<ServiceCachePayload>(await cacheKey(token), c.enc, "opw-cli-sa-cache");
      await newApi(parseServiceToken(token).url, p.token).signout().catch(() => {});
    } catch {
      /* ignore */
    }
    removeFile(cachePath(token));
    return null;
  }
  try {
    const p = await decryptJSON<ServiceCachePayload>(await cacheKey(token), c.enc, "opw-cli-sa-cache");
    writeJson(cachePath(token), { ...c, lastUsedAt: now });
    return p;
  } catch {
    removeFile(cachePath(token));
    return null;
  }
}

async function writeServiceCache(token: string, p: ServiceCachePayload) {
  if (!cacheOn()) return;
  const now = Date.now();
  writeJson(cachePath(token), { v: 1, createdAt: now, lastUsedAt: now, enc: await encryptJSON(await cacheKey(token), p, "opw-cli-sa-cache") } satisfies ServiceCache);
}

async function openService(token: string, g: GlobalOptions): Promise<Ctx> {
  if (g.offline) throw offlineError("--offline isn't available with a service account token (there's no offline copy).");
  const parsed = parseServiceToken(token);
  // OPENPASSWORD_SERVER: reach the server at another address than the one in the token (e.g. inside a container network)
  const t = { ...parsed, url: process.env.OPENPASSWORD_SERVER?.replace(/\/+$/, "") || parsed.url };
  activeServiceToken = token;
  const cached = await readServiceCache(token);
  if (cached) {
    try {
      const keys = await unlockKeysetWithSymKey(fromB64(cached.symKey), cached.keyset);
      const ctx = new Ctx({ kind: "service", acct: null, server: t.url, api: newApi(t.url, cached.token), keys, user: cached.user, accountInfo: cached.account, policies: null, keyset: cached.keyset, kdf: null });
      ctx.sessionSource = "token";
      await ctx.sync(true);
      return ctx;
    } catch (e) {
      if (!(e instanceof CliError) || e.exitCode !== EXIT.AUTH) throw e;
      // the cached session was rejected: sign in again below
    }
  }
  const api = newApi(t.url);
  let r;
  try {
    r = await login(api, { email: t.email, secretKey: t.secretKey, password: t.password }, deviceName(true));
  } catch (e) {
    if (e instanceof MfaRequiredError) throw authError("This service account asks for two-factor authentication, which service accounts can't use.");
    if (e instanceof ApiError && e.status === 401) throw authError("The service account token was rejected: the service account may have been deleted, or its token rotated or expired.", undefined, "bad_token");
    throw apiFailure(e, t.url);
  }
  const ctx = new Ctx({ kind: "service", acct: null, server: t.url, api, keys: r.keys, user: r.session.user, accountInfo: r.session.account, policies: null, keyset: r.session.keyset, kdf: r.kdf });
  ctx.sessionSource = "token";
  await writeServiceCache(token, { token: r.session.token, symKey: toB64(await rawSymKey(r.keys)), keyset: r.session.keyset, user: r.session.user, account: r.session.account }).catch(() => {});
  await ctx.sync(true);
  return ctx;
}

/** Ends a cached service account session (opw signout with a token). */
export async function signoutService(token: string): Promise<boolean> {
  activeServiceToken = token;
  const c = await readServiceCache(token);
  removeFile(cachePath(token));
  if (!c) return false;
  await newApi(parseServiceToken(token).url, c.token).signout().catch(() => {});
  return true;
}

