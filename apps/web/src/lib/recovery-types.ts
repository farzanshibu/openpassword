/**
 * Shapes and small helpers shared by the server and the web client for emergency access, starting over and the
 * "ways back in" overview (see docs/account-security.md). No secrets and no server-only imports here.
 */
import type { EncBlob, Keyset, PublicKeyJwk } from "@openpassword/core";
import { msg } from "@openpassword/core";

export type EmergencyAccess = "view" | "takeover";
/** invited → accepted (by the contact) → active (confirmed by the grantor) → requested → approved */
export type EmergencyState = "invited" | "accepted" | "active" | "requested" | "approved";

export const WAIT_CHOICES = [
  { hours: 24, label: msg("1 day") },
  { hours: 72, label: msg("3 days") },
  { hours: 168, label: msg("7 days") },
  { hours: 336, label: msg("14 days") },
  { hours: 720, label: msg("30 days") },
];
export const DEFAULT_WAIT_HOURS = 168;
export const MIN_WAIT_HOURS = 24;
export const MAX_WAIT_HOURS = 2160;
export const MAX_CONTACTS = 5;

export interface EmergencyGrantInfo {
  id: string;
  /** the other person: the contact in `contacts`, the grantor in `grantors` */
  person: { name: string | null; email: string };
  access: EmergencyAccess;
  waitHours: number;
  state: EmergencyState;
  requestedAt: number | null;
  availableAt: number | null;
  /** the wait is over (or the grantor approved): the key can be fetched now */
  available: boolean;
  /** one of the two people got new encryption keys since this was set up: it has to be confirmed again */
  stale: boolean;
  /** why this can't be used at the moment (suspended, turned off by an administrator…), if so */
  blocked: string | null;
  /** the public key to compare and wrap to: the contact's (for the grantor) or the grantor's */
  publicKey: PublicKeyJwk | null;
}

export interface EmergencyList {
  /** false when an administrator turned emergency access off, or this account type can't use it */
  enabled: boolean;
  /** highest access level this person can give, to a contact outside their account and to one inside it */
  maxAccess: { inside: EmergencyAccess; outside: EmergencyAccess | null };
  contacts: EmergencyGrantInfo[];
  grantors: EmergencyGrantInfo[];
}

export interface EmergencyData {
  access: EmergencyAccess;
  grantor: { id: string; name: string; email: string };
  /** the grantor's account key, wrapped to the contact's public key */
  encKey: string;
  keyset: Keyset;
  /** the grantor is in Travel Mode: only travel-safe vaults are included */
  travelMode: boolean;
  vaults: { id: string; type: string; encAttrs: EncBlob; encVaultKey: string }[];
  items: { id: string; vaultId: string; enc: EncBlob; state: string; version: number; updatedAt: number }[];
}

export interface ResetPlan {
  email: string;
  name: string;
  accountName: string;
  accountType: string;
  /** the whole account is erased (there's nobody else in it) */
  wholeAccount: boolean;
  items: number;
  vaults: number;
  files: number;
  shareLinks: number;
  /** shared vaults the person loses access to until an administrator restores it (they aren't erased) */
  sharedVaults: number;
  passkeys: number;
  contacts: number;
  contactFor: number;
  /** family accounts: organisers who might restore access without erasing anything */
  organisers: string[];
}

export interface ResetStatus {
  resetId: string;
  token: string;
  state: "verified" | "waiting";
  plan: ResetPlan;
  readyAt: number | null;
  delayHours: number;
}

export const RESET_PHRASE = "erase my data";

export interface RecoveryOverview {
  recoveryCode: { available: boolean; createdAt: number | null; delayHours: number };
  passkeys: { allowed: boolean; count: number };
  /** signed-in devices (password accounts) or trusted devices (single sign-on) */
  devices: number;
  admin: { kind: "none" | "family" | "business"; admins: { name: string; email: string }[]; recoveryKey: boolean };
  contacts: { ready: number; pending: number };
  twoFactor: { on: boolean; recoveryCodesLeft: number };
  reset: { enabled: boolean; delayHours: number; pending: { id: string; createdAt: number; readyAt: number } | null };
  /** emergency-access requests for my account that I haven't answered */
  requests: { id: string; name: string | null; email: string; access: EmergencyAccess; availableAt: number }[];
  /** something besides the password and Secret Key can get this person back in */
  backedUp: boolean;
}

/** Stable text of a public key, so both sides (and the server) hash the same bytes whatever the property order. */
export function canonicalKey(jwk: unknown): string {
  const sort = (v: unknown): unknown =>
    Array.isArray(v) ? v.map(sort) : v && typeof v === "object" ? Object.fromEntries(Object.keys(v).sort().map((k) => [k, sort((v as Record<string, unknown>)[k])])) : v;
  return JSON.stringify(sort(jwk));
}
