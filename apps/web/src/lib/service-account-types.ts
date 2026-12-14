import type { ActivityEntry, ItemUsageAction, Keyset, PublicKeyJwk, ServiceAccountInfo } from "@openpassword/core";

/** What the admin console's service account routes send and take (server/service-accounts.ts). */

export interface ServiceAccount extends ServiceAccountInfo {
  /** the SCIM bridge's account */
  provisioner: boolean;
  /** the token stops working at this time; null: never */
  expiresAt: number | null;
  rotatedAt: number | null;
  /** last sign-in or request, whichever is later */
  lastUsedAt: number | null;
}

export interface ServiceAccountDetail {
  account: ServiceAccount;
  publicKey: PublicKeyJwk;
  /** direct grants; `rotatable`: the signed-in administrator has at least the same access */
  vaults: { vaultId: string; type: string; permissions: number; rotatable: boolean }[];
  /** group keys the account holds; `rotatable`: the administrator holds them too */
  groups: { groupId: string; name: string; rotatable: boolean }[];
  sessions: { deviceName: string; ip: string | null; createdAt: number; lastSeenAt: number }[];
  activity: ActivityEntry[];
  /** item use that apps reported for this account, newest first */
  usage: { itemId: string; vaultId: string; action: ItemUsageAction; field: string | null; ip: string | null; at: number }[];
  usageLast30Days: number;
}

export interface ServiceAccountRotation {
  salt: string;
  iterations: number;
  verifier: string;
  keyset: Keyset;
  vaultKeys: { vaultId: string; encVaultKey: string }[];
  groupKeys: { groupId: string; encGroupKey: string }[];
  /** left out: keep the current date */
  expiresAt?: number | null;
}
