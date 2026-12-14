/**
 * Platform-neutral client protocol: sign in (SRP + two-factor), account creation, vault/item
 * encryption and sync decryption. Used by the web app, the browser extension and future clients.
 */
import { ApiError, type ApiClient, type SecondFactor, type SrpProof } from "./api.ts";
import {
  KDF_ITERATIONS,
  createKeyset,
  decryptBytes,
  decryptJSON,
  deriveKeys,
  encryptJSON,
  exportAesKey,
  generateAesKey,
  groupAad,
  importPublicKey,
  newId,
  newSalt,
  openSharedPrivateKey,
  unlockKeyset,
  unwrapVaultKey,
  wrapVaultKey,
  type EncBlob,
  type Keyset,
  type PublicKeyJwk,
  type UnlockedKeyset,
} from "./crypto.ts";
import { srpClientProof, srpVerifier } from "./srp.ts";
import { vaultPermissions } from "./permissions.ts";
import { itemState, type CredentialChange, type MfaMethods, type Item, type ItemData, type ItemRecord, type SessionInfo, type SyncResponse, type Vault, type VaultAttrs, type VaultRecord, type VaultType } from "./types.ts";
import { t } from "./i18n/index.ts";

// ───────────────────────────── sign in ─────────────────────────────

export interface Credentials {
  email: string;
  secretKey: string;
  password: string;
  /** credentialStamp from this device's last sign-in (SessionInfo.credentialStamp), to detect out-of-date details */
  stamp?: string | null;
}

export interface LoginResult {
  session: SessionInfo;
  keys: UnlockedKeyset;
  encKey: CryptoKey;
  /** key-derivation parameters, kept on the device so it can unlock its offline copy */
  kdf: { salt: string; iterations: number };
}

export class SsoRequiredError extends Error {
  constructor() {
    super(t("This account signs in with single sign-on."));
  }
}

export class ServerProofError extends Error {
  constructor() {
    super(t("The server couldn't prove it knows your account. Don't continue signing in."));
  }
}

/** Thrown by login() when two-factor authentication is needed. Call `complete()` with the code. */
export class MfaRequiredError extends Error {
  mfaToken: string;
  complete: (c: SecondFactor) => Promise<LoginResult>;
  /** second factors the account has; older servers don't say (authenticator app only) */
  methods: MfaMethods;
  constructor(mfaToken: string, complete: MfaRequiredError["complete"], methods: MfaMethods = { totp: true, securityKeys: 0 }) {
    super(t("Two-factor authentication required"));
    this.mfaToken = mfaToken;
    this.complete = complete;
    this.methods = methods;
  }
}

/**
 * This device's sign-in details are out of date: the Secret Key was replaced (regenerated, or the account was
 * recovered) — or, for `password`, the password was changed and the one entered didn't work. Delete what the device
 * keeps for the account (offline copy, saved Secret Key) and sign in again with the new details.
 */
export class CredentialsChangedError extends Error {
  kind: CredentialChange;
  at: number;
  constructor(kind: CredentialChange, at: number) {
    super(
      kind === "password" ? t("Your account password was changed on another device. Enter the new password.") : kind === "secret_key" ? t("Your Secret Key was replaced on another device. Sign in again with the new Secret Key from your new Emergency Kit.") : t("Your account was recovered or set up again, so it has a new password and Secret Key. Sign in again with them."),
    );
    this.kind = kind;
    this.at = at;
  }
}

/** Runs the SRP handshake with the given credentials and returns a proof the server can verify. */
export async function srpAuthenticate(api: ApiClient, c: Credentials) {
  const email = c.email.trim().toLowerCase();
  const st = await api.srpStart(email, c.stamp);
  if (st.authMethod === "sso") throw new SsoRequiredError();
  // A replaced Secret Key can't work: say so instead of reporting a wrong password.
  if (st.credentialsChanged && st.credentialsChanged.kind !== "password") throw new CredentialsChangedError(st.credentialsChanged.kind, st.credentialsChanged.at);
  const { encKey, authKey } = await deriveKeys(c.password, c.secretKey, email, st.salt, st.iterations);
  const p = await srpClientProof(authKey, st.B);
  const proof: SrpProof = { handshakeId: st.handshakeId, A: p.A, M1: p.M1 };
  return { proof, expectedM2: p.M2, encKey, authKey, kdf: { salt: st.salt, iterations: st.iterations }, credentialsChanged: st.credentialsChanged ?? null };
}

export async function login(api: ApiClient, c: Credentials, deviceName: string): Promise<LoginResult> {
  const a = await srpAuthenticate(api, c);
  let r: Awaited<ReturnType<ApiClient["srpVerify"]>>;
  try {
    r = await api.srpVerify({ ...a.proof, deviceName });
  } catch (e) {
    if (a.credentialsChanged && e instanceof ApiError && e.code === "bad_credentials") throw new CredentialsChangedError(a.credentialsChanged.kind, a.credentialsChanged.at);
    throw e;
  }
  if (r.M2 !== a.expectedM2) throw new ServerProofError();
  const finish = async (session: SessionInfo): Promise<LoginResult> => {
    api.token = session.token;
    return { session, keys: await unlockKeyset(a.encKey, session.keyset), encKey: a.encKey, kdf: a.kdf };
  };
  if ("mfaRequired" in r) {
    throw new MfaRequiredError(r.mfaToken, async (m) => finish(await api.mfaVerify({ mfaToken: r.mfaToken, ...m })), r.methods);
  }
  return finish(r);
}

// ───────────────────────────── account material ─────────────────────────────

export interface AccountMaterial {
  salt: string;
  iterations: number;
  verifier: string;
  keyset: Keyset;
  keys: UnlockedKeyset;
  encKey: CryptoKey;
}

/** Everything the server needs to create (or recover) an account, derived on this device. */
export async function createAccountMaterial(email: string, password: string, secretKey: string): Promise<AccountMaterial> {
  const salt = newSalt();
  const { encKey, authKey } = await deriveKeys(password, secretKey, email.trim().toLowerCase(), salt, KDF_ITERATIONS);
  const { keyset, unlocked } = await createKeyset(encKey);
  return { salt, iterations: KDF_ITERATIONS, verifier: srpVerifier(authKey), keyset, keys: unlocked, encKey };
}

/** New salt + verifier for a password change (the keyset is re-wrapped by the caller). */
export async function passwordMaterial(email: string, password: string, secretKey: string) {
  const salt = newSalt();
  const { encKey, authKey } = await deriveKeys(password, secretKey, email.trim().toLowerCase(), salt, KDF_ITERATIONS);
  return { salt, iterations: KDF_ITERATIONS, verifier: srpVerifier(authKey), encKey };
}

// ───────────────────────────── vaults ─────────────────────────────

export const vaultAad = (id: string) => `vault:${id}`;

export async function newVaultRecord(attrs: VaultAttrs, type: VaultType, publicKey: CryptoKey, recoveryPublicKey?: CryptoKey | null) {
  const id = newId();
  const key = await generateAesKey();
  return {
    key,
    record: {
      id,
      type,
      encAttrs: await encryptJSON(key, attrs, vaultAad(id)),
      encVaultKey: await wrapVaultKey(key, publicKey),
      recoveryEncVaultKey: recoveryPublicKey ? await wrapVaultKey(key, recoveryPublicKey) : null,
    },
  };
}

/** Caches unwrapped vault and group keys for one unlocked account. */
export class KeyRing {
  keys: UnlockedKeyset;
  vaultKeys = new Map<string, CryptoKey>();
  groupPrivateKeys = new Map<string, CryptoKey>();
  constructor(keys: UnlockedKeyset) {
    this.keys = keys;
  }

  async groupPrivateKey(via: NonNullable<VaultRecord["via"]>): Promise<CryptoKey> {
    const hit = this.groupPrivateKeys.get(via.groupId);
    if (hit) return hit;
    const groupKey = await unwrapVaultKey(via.encGroupKey, this.keys.privateKey);
    const pk = await openSharedPrivateKey(groupKey, via.groupEncPrivateKey, groupAad(via.groupId));
    this.groupPrivateKeys.set(via.groupId, pk);
    return pk;
  }

  async vaultKey(rec: Pick<VaultRecord, "id" | "encVaultKey" | "via">): Promise<CryptoKey> {
    const hit = this.vaultKeys.get(rec.id);
    if (hit) return hit;
    const unwrapWith = rec.via ? await this.groupPrivateKey(rec.via) : this.keys.privateKey;
    const key = await unwrapVaultKey(rec.encVaultKey, unwrapWith);
    this.vaultKeys.set(rec.id, key);
    return key;
  }
}

export async function openVault(ring: KeyRing, rec: VaultRecord): Promise<Vault> {
  const key = await ring.vaultKey(rec);
  const attrs = await decryptJSON<VaultAttrs>(key, rec.encAttrs, vaultAad(rec.id));
  return {
    ...attrs,
    id: rec.id,
    type: rec.type,
    permission: rec.permission,
    permissions: vaultPermissions(rec),
    createdAt: rec.createdAt,
    updatedAt: rec.updatedAt,
    memberCount: rec.memberCount,
    travelSafe: rec.travelSafe,
  };
}

// ───────────────────────────── items ─────────────────────────────

export function itemPayload(item: Item): ItemData {
  const { id: _id, vaultId: _v, version: _ver, ...data } = item;
  void _id;
  void _v;
  void _ver;
  return data;
}

export async function encryptItem(key: CryptoKey, item: Item): Promise<{ enc: EncBlob; state: ReturnType<typeof itemState>; trashedAt: number | null }> {
  return { enc: await encryptJSON(key, itemPayload(item), item.id), state: itemState(item), trashedAt: item.trashedAt ?? null };
}

export async function decryptItem(key: CryptoKey, rec: ItemRecord): Promise<Item> {
  const data = await decryptJSON<ItemData>(key, rec.enc, rec.id);
  return { ...data, ...stateFromServer(data, rec), history: data.history ?? [], id: rec.id, vaultId: rec.vaultId, version: rec.version };
}

/**
 * The server's record of whether an item is active, archived or in Recently Deleted wins over the copy inside the
 * encrypted item: the server checks Archive items / Delete items permissions on that state, and someone who can
 * only edit could otherwise make an item look archived or deleted to everyone else.
 */
function stateFromServer(data: Pick<ItemData, "archivedAt" | "trashedAt">, rec: Pick<ItemRecord, "state" | "updatedAt">): Pick<ItemData, "archivedAt" | "trashedAt"> {
  const archivedAt = data.archivedAt ?? null;
  const trashedAt = data.trashedAt ?? null;
  if (rec.state === "active") return { archivedAt: null, trashedAt: null };
  if (rec.state === "archived") return { archivedAt: archivedAt ?? rec.updatedAt, trashedAt: null };
  if (rec.state === "trashed") return { archivedAt, trashedAt: trashedAt ?? rec.updatedAt };
  return { archivedAt, trashedAt };
}

export interface SyncState {
  vaults: Vault[];
  items: Record<string, Item>;
  serverTime: number;
  travelMode: boolean;
  /** vaults whose key the recovery key can't open yet (see addRecoveryWraps) */
  needsRecoveryWrap: string[];
}

/** Applies a sync response: opens vaults, decrypts changed items, drops tombstones and vaults I lost. */
export async function applySync(ring: KeyRing, r: SyncResponse, previous: Record<string, Item>, full: boolean): Promise<SyncState> {
  const vaults: Vault[] = [];
  for (const rec of r.vaults) {
    try {
      vaults.push(await openVault(ring, rec));
    } catch (e) {
      console.warn("Could not open vault", rec.id, e);
    }
  }
  const ids = new Set(vaults.map((v) => v.id));
  for (const id of [...ring.vaultKeys.keys()]) if (!ids.has(id)) ring.vaultKeys.delete(id);
  const items: Record<string, Item> = {};
  if (!full) for (const [id, it] of Object.entries(previous)) if (ids.has(it.vaultId)) items[id] = it;
  for (const rec of r.items) {
    if (rec.deleted) {
      delete items[rec.id];
      continue;
    }
    if (!ids.has(rec.vaultId)) continue;
    const local = items[rec.id];
    if (local && local.version >= rec.version) continue;
    try {
      items[rec.id] = await decryptItem(await ring.vaultKey(r.vaults.find((v) => v.id === rec.vaultId)!), rec);
    } catch (e) {
      console.warn("Could not decrypt item", rec.id, e);
    }
  }
  vaults.sort((a, b) => (a.type === "personal" ? -1 : b.type === "personal" ? 1 : a.name.localeCompare(b.name)));
  return {
    vaults,
    items,
    serverTime: r.serverTime,
    travelMode: r.travelMode,
    needsRecoveryWrap: r.recoveryPublicKey ? r.vaults.filter((v) => !v.recoveryWrapped && ids.has(v.id)).map((v) => v.id) : [],
  };
}

/** Lets the account recovery key open vaults that don't have a recovery copy of their key yet. */
export async function addRecoveryWraps(api: ApiClient, ring: KeyRing, vaultIds: string[], recoveryPublicKey: PublicKeyJwk) {
  if (!vaultIds.length) return;
  const pub = await importPublicKey(recoveryPublicKey);
  for (const id of vaultIds) {
    const key = ring.vaultKeys.get(id);
    if (!key) continue;
    try {
      await api.addVaultRecovery(id, await wrapVaultKey(key, pub));
    } catch {
      /* someone else may have added it */
    }
  }
}

export async function rawSymKey(keys: UnlockedKeyset): Promise<Uint8Array<ArrayBuffer>> {
  return exportAesKey(keys.symKey);
}

export async function decryptWith(key: CryptoKey, blob: EncBlob, aad?: string) {
  return decryptBytes(key, blob, aad);
}
