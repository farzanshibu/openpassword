/**
 * Offline copies: what a device keeps so it can unlock and read an account without reaching the server.
 *
 * Everything secret in a copy is ciphertext, exactly as the server stores it:
 *  - the keyset is encrypted with the account unlock key (account password + Secret Key, via 2SKD),
 *  - vault keys are wrapped to the account's public key (or to a group's, see VaultRecord.via),
 *  - items are encrypted with their vault key.
 * The device also remembers the Secret Key, so someone holding an unlocked computer account could try to guess
 * the account password against the copy — each guess costs the full key derivation (PBKDF2, 650,000 rounds).
 * That is the same trade-off as any password manager with an offline cache; a strong account password is what
 * protects it. The copy mirrors what sync returns, so Travel Mode and removed vault access shrink it on the next
 * sync, and signing out deletes it.
 */
import { deriveKeys, unlockKeyset, type Keyset, type UnlockedKeyset } from "./crypto.ts";
import { KeyRing, applySync, type SyncState } from "./session.ts";
import type { CollectionRecord } from "./collections.ts";
import type { AccountInfo, ItemRecord, Policies, SyncResponse, UserInfo, VaultRecord } from "./types.ts";
import { t } from "./i18n/index.ts";

export const OFFLINE_COPY_VERSION = 1;

export interface OfflineRecords {
  /** server time of the sync these records reflect (pass to the next delta sync) */
  serverTime: number;
  vaults: VaultRecord[];
  /** live items only (tombstones are applied, not kept) */
  items: ItemRecord[];
  travelMode: boolean;
  /** my collections (encrypted with my account key); absent in copies from servers and apps without them */
  collections?: CollectionRecord[];
}

export interface OfflineCopy extends OfflineRecords {
  version: typeof OFFLINE_COPY_VERSION;
  userId: string;
  email: string;
  /** key-derivation parameters for the account password */
  kdf: { salt: string; iterations: number };
  keyset: Keyset;
  user: UserInfo;
  account: AccountInfo;
  policies: Policies | null;
  savedAt: number;
}

/**
 * Folds a sync response into the records a device keeps. Sync responses always list every vault I can open,
 * but only the items that changed since `since` (or all of them when `full`).
 */
export function mergeSyncRecords(prev: OfflineRecords | null, r: SyncResponse, full: boolean): OfflineRecords {
  const items = new Map<string, ItemRecord>();
  if (!full && prev) for (const it of prev.items) items.set(it.id, it);
  for (const rec of r.items) {
    if (rec.deleted) {
      items.delete(rec.id);
      continue;
    }
    const have = items.get(rec.id);
    if (!have || have.version <= rec.version) items.set(rec.id, rec);
  }
  const vaultIds = new Set(r.vaults.map((v) => v.id));
  for (const [id, it] of items) if (!vaultIds.has(it.vaultId)) items.delete(id);
  const collections = r.collections ?? prev?.collections;
  return { serverTime: r.serverTime, vaults: r.vaults, items: [...items.values()], travelMode: r.travelMode, ...(collections ? { collections } : {}) };
}

/** True when a sync response changes what an offline copy holds (so it's worth writing again). */
export function syncChangesRecords(prev: OfflineRecords | null, r: SyncResponse, full: boolean): boolean {
  if (!prev || full || r.items.length > 0 || r.travelMode !== prev.travelMode) return true;
  if (r.collections && JSON.stringify(r.collections) !== JSON.stringify(prev.collections ?? [])) return true;
  return JSON.stringify(r.vaults) !== JSON.stringify(prev.vaults);
}

export class OfflinePasswordError extends Error {
  constructor() {
    super(t("Incorrect password."));
  }
}

export interface OfflineUnlock {
  keys: UnlockedKeyset;
  ring: KeyRing;
  state: SyncState;
}

/**
 * Unlocks an offline copy on this device: derives the account unlock key from the password and Secret Key,
 * opens the keyset, then the vaults and items. Throws OfflinePasswordError when the password (or Secret Key)
 * is wrong — the keyset's authenticated encryption is the check, nothing is compared in the clear.
 */
export async function unlockOfflineCopy(copy: OfflineCopy, password: string, secretKey: string): Promise<OfflineUnlock> {
  let keys: UnlockedKeyset;
  try {
    const { encKey } = await deriveKeys(password, secretKey, copy.email.trim().toLowerCase(), copy.kdf.salt, copy.kdf.iterations);
    keys = await unlockKeyset(encKey, copy.keyset);
  } catch {
    throw new OfflinePasswordError();
  }
  const ring = new KeyRing(keys);
  const state = await applySync(ring, { serverTime: copy.serverTime, vaults: copy.vaults, items: copy.items, travelMode: copy.travelMode, recoveryPublicKey: null }, {}, true);
  return { keys, ring, state };
}
