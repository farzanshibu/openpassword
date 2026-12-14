/**
 * Collections: a person's own groupings of vaults ("Work", "Family"), used to filter the apps. They
 * belong to one person and don't change who can open a vault. The definition is end-to-end encrypted with the
 * person's account key (the symmetric key in their keyset), so the server stores it for syncing across their
 * devices without learning names or which vaults are in which collection.
 */
import { decryptJSON, encryptJSON, type EncBlob } from "./crypto.ts";

export interface CollectionData {
  name: string;
  /** a VaultIcon id */
  icon: string;
  color: string;
  /** vaults in the collection (when includeNewVaults is off) */
  vaultIds: string[];
  /** every vault, including ones I get later, except excludedVaultIds */
  includeNewVaults: boolean;
  excludedVaultIds: string[];
  /** position in lists */
  order: number;
}

/** As stored by the server. */
export interface CollectionRecord {
  id: string;
  enc: EncBlob;
  version: number;
  updatedAt: number;
}

export interface Collection extends CollectionData {
  id: string;
  version: number;
}

export const collectionAad = (id: string) => `collection:${id}`;

export const emptyCollection = (name = ""): CollectionData => ({ name, icon: "vault", color: "#4f7cff", vaultIds: [], includeNewVaults: false, excludedVaultIds: [], order: 0 });

export function encryptCollection(accountKey: CryptoKey, c: Pick<Collection, "id"> & CollectionData): Promise<EncBlob> {
  const data: CollectionData = {
    name: c.name,
    icon: c.icon,
    color: c.color,
    vaultIds: [...new Set(c.vaultIds)],
    includeNewVaults: !!c.includeNewVaults,
    excludedVaultIds: [...new Set(c.excludedVaultIds)],
    order: c.order ?? 0,
  };
  return encryptJSON(accountKey, data, collectionAad(c.id));
}

export async function decryptCollection(accountKey: CryptoKey, rec: CollectionRecord): Promise<Collection> {
  const d = await decryptJSON<Partial<CollectionData>>(accountKey, rec.enc, collectionAad(rec.id));
  return { ...emptyCollection(), ...d, vaultIds: d.vaultIds ?? [], excludedVaultIds: d.excludedVaultIds ?? [], id: rec.id, version: rec.version };
}

/** Decrypts every collection it can (a damaged one is skipped) and sorts them. */
export async function decryptCollections(accountKey: CryptoKey, recs: CollectionRecord[]): Promise<Collection[]> {
  const out: Collection[] = [];
  for (const r of recs) {
    try {
      out.push(await decryptCollection(accountKey, r));
    } catch {
      /* skip */
    }
  }
  return out.sort((a, b) => a.order - b.order || a.name.localeCompare(b.name));
}

export const collectionIncludes = (c: Pick<CollectionData, "vaultIds" | "includeNewVaults" | "excludedVaultIds">, vaultId: string): boolean =>
  c.includeNewVaults ? !c.excludedVaultIds.includes(vaultId) : c.vaultIds.includes(vaultId);

/** The vault ids of `vaults` in the collection. */
export const collectionVaults = <V extends { id: string }>(c: Pick<CollectionData, "vaultIds" | "includeNewVaults" | "excludedVaultIds">, vaults: V[]): V[] =>
  vaults.filter((v) => collectionIncludes(c, v.id));

/** Adds or removes one vault, keeping the include-new-vaults mode. */
export function setCollectionVault<C extends Pick<CollectionData, "vaultIds" | "includeNewVaults" | "excludedVaultIds">>(c: C, vaultId: string, on: boolean): C {
  if (c.includeNewVaults) {
    const ex = c.excludedVaultIds.filter((id) => id !== vaultId);
    return { ...c, excludedVaultIds: on ? ex : [...ex, vaultId] };
  }
  const ids = c.vaultIds.filter((id) => id !== vaultId);
  return { ...c, vaultIds: on ? [...ids, vaultId] : ids };
}
