/**
 * SCIM provisioning (docs/scim.md): what the admin console configures and what the key-holding bridge
 * (`opw scim-bridge`) asks the server for. The SCIM 2.0 endpoints themselves are only used by identity providers.
 */
import type { PublicKeyJwk } from "./crypto.ts";
import type { UserRole } from "./types.ts";

/**
 * Role of the bridge's service account. It can only confirm people the identity provider invited, create keys for
 * SCIM groups and hand those keys to the members the identity provider chose.
 */
export const PROVISIONER_ROLE = "provisioner";

export interface ScimSettings {
  /** what a SCIM DELETE of a person does; deletion is irreversible, so the default is "suspend" */
  onDelete: "suspend" | "delete";
  /** people whose SCIM `userType` is this are invited as guests ("" = off) */
  guestUserType: string;
  /** people added to the SCIM group with this name (before they sign up) are invited as guests ("" = off) */
  guestGroup: string;
}

export interface ScimTokenInfo {
  id: string;
  createdAt: number;
  createdBy: string | null;
  expiresAt: number | null;
  revokedAt: number | null;
  lastUsedAt: number | null;
}

export interface ScimBridgeInfo {
  id: string;
  name: string;
  email: string;
  publicKey: PublicKeyJwk;
  createdAt: number;
  lastAuthAt: number | null;
}

export interface ScimAdminInfo {
  settings: ScimSettings;
  tokens: ScimTokenInfo[];
  bridges: ScimBridgeInfo[];
  stats: { invited: number; awaitingConfirmation: number; groups: number; pendingMemberships: number };
}

/** GET /api/scim/pending: the bridge's work list. */
export interface ScimPending {
  /** people who signed up from a SCIM invitation and wait to be confirmed */
  confirm: { userId: string; email: string; name: string; role: UserRole; publicKey: PublicKeyJwk }[];
  /** SCIM groups; `myEncGroupKey` is null when the bridge doesn't hold the group's key */
  groups: { id: string; name: string; publicKey: PublicKeyJwk | null; myEncGroupKey: string | null }[];
  /** who should get which group key: memberships the identity provider asked for, and holders missing a key */
  wraps: { groupId: string; userId: string; publicKey: PublicKeyJwk }[];
  /** active owners and administrators, who hold every group key */
  managers: { userId: string; publicKey: PublicKeyJwk }[];
}
