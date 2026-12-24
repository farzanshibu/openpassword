import type { EncBlob, Keyset, PublicKeyJwk } from "./crypto.ts";
import type { CollectionRecord } from "./collections.ts";

export type CategoryId =
  | "LOGIN"
  | "SECURE_NOTE"
  | "CREDIT_CARD"
  | "IDENTITY"
  | "API_CREDENTIAL"
  | "DOCUMENT"
  | "BANK_ACCOUNT"
  | "CRYPTO_WALLET"
  | "DATABASE"
  | "DRIVER_LICENSE"
  | "EMAIL_ACCOUNT"
  | "MEDICAL_RECORD"
  | "MEMBERSHIP"
  | "OUTDOOR_LICENSE"
  | "PASSPORT"
  | "PASSWORD"
  | "REWARD_PROGRAM"
  | "SSH_KEY"
  | "SERVER"
  | "SOCIAL_SECURITY_NUMBER"
  | "SOFTWARE_LICENSE"
  | "WIRELESS_ROUTER"
  | "ENVIRONMENT";

export type FieldType =
  | "text"
  | "concealed"
  | "email"
  | "url"
  | "phone"
  | "date" // YYYY-MM-DD
  | "monthYear" // YYYY-MM
  | "otp" // otpauth:// URI or base32 secret
  | "address"
  | "menu"
  | "file"
  | "reference" // "Sign in with" another item
  | "multiline"
  | "sshKey" // OpenSSH private key
  | "creditCardNumber"
  | "creditCardType"
  | "passkey"; // WebAuthn credential created by the browser extension

export type FieldPurpose = "USERNAME" | "PASSWORD";

export interface Address {
  street: string;
  city: string;
  state: string;
  zip: string;
  country: string;
}

export interface FileRef {
  fileId: string;
  name: string;
  size: number;
  mime: string;
  /** base64 SHA-256 of the contents, checked on every download (crypto.ts) */
  sha256: string;
}

/** A WebAuthn (FIDO2) credential stored in the vault. The private key never leaves the vault/extension. */
export interface PasskeyData {
  credentialId: string; // base64url
  rpId: string;
  rpName: string;
  userHandle: string; // base64url
  userName: string;
  userDisplayName: string;
  /** ES256 private key as JWK, or an ML-DSA key as an "AKP" JWK (mldsa.ts): check with isAkpJwk() */
  privateKeyJwk: JsonWebKey;
  /** COSE public key, base64url (for display / export) */
  publicKeyCose: string;
  signCount: number;
  createdAt: number;
  lastUsedAt?: number;
  /**
   * WebAuthn PRF extension (CTAP hmac-secret): the credential's two secrets, 32 random bytes each, base64url. `uv` is
   * for requests with user verification (always the case here), `noUv` for those without. Only passkeys whose website
   * asked for PRF when they were created have it, and it's never added later: sites derive encryption keys from it.
   */
  hmac?: { uv: string; noUv: string };
}

export interface Field {
  id: string;
  type: FieldType;
  label: string;
  value: string;
  purpose?: FieldPurpose;
  options?: string[];
  address?: Address;
  file?: FileRef;
  /** id of the item this field signs in with */
  ref?: string;
  /** "Sign in with …": the provider (see social-login.ts, e.g. "google") and the account used there */
  signIn?: { provider: string; account?: string };
  /** concealed fields: the generator recipe last used */
  recipe?: GeneratorOptions;
  passkey?: PasskeyData;
  /** date and month/year fields: warn this many days before the date (0: never; absent: 30 for fields named like an expiry) */
  alertDays?: number;
  /** a "reference" field linking a related item (see related.ts), not a "Sign in with" method */
  related?: boolean;
}

export interface Section {
  id: string;
  title: string;
  fields: Field[];
}

/** a place the item belongs to (locations.ts) */
export interface ItemLocation {
  id: string;
  name: string;
  lat: number;
  lng: number;
}

export type AutofillBehavior = "default" | "exact" | "never";

export interface Website {
  id: string;
  url: string;
  label: string;
  autofill: AutofillBehavior;
}

export interface ShareMeta {
  id: string;
  createdAt: number;
  expiresAt: number;
  oneTime: boolean;
  /**
   * the link's fragment; stored encrypted inside the item so the link can be copied again. Format 1 (no `v`): the
   * AES key itself, link /share/{id}#{key}. Format 2: the share secret, link /share#{secret} (see deriveShareSecret).
   */
  key: string;
  emails: string[];
  /** link format; absent = 1 */
  v?: 2;
}

/** Everything about an item that is end-to-end encrypted with its vault key. */
export interface ItemData {
  title: string;
  category: CategoryId;
  /** sections[0] is the untitled primary section */
  sections: Section[];
  websites: Website[];
  notes: string;
  tags: string[];
  favorite: boolean;
  createdAt: number;
  updatedAt: number;
  createdBy?: string;
  updatedBy?: string;
  archivedAt?: number | null;
  trashedAt?: number | null;
  history: ItemVersion[];
  shares?: ShareMeta[];
  locations?: ItemLocation[];
  /** watchtower alert kinds dismissed for this item */
  ignoredAlerts?: WatchtowerKind[];
  /** "LOGIN" item that 'Sign in with' points to etc. */
  lastUsedAt?: number;
  /** a starting point for new items (templates.ts), kept out of lists, search, filling and Watchtower */
  template?: true;
}

export interface ItemVersion {
  savedAt: number;
  savedBy?: string;
  snapshot: Omit<ItemData, "history" | "shares">;
}

export interface Item extends ItemData {
  id: string;
  vaultId: string;
  version: number;
}

export type ItemState = "active" | "archived" | "trashed";

export const itemState = (i: Pick<ItemData, "archivedAt" | "trashedAt">): ItemState =>
  i.trashedAt ? "trashed" : i.archivedAt ? "archived" : "active";

export type VaultIcon =
  | "vault"
  | "personal"
  | "briefcase"
  | "home"
  | "heart"
  | "star"
  | "code"
  | "cloud"
  | "shield"
  | "wallet"
  | "plane"
  | "gamepad"
  | "graduation"
  | "music"
  | "camera"
  | "leaf";

export interface VaultAttrs {
  name: string;
  description: string;
  icon: VaultIcon;
  color: string;
}

export type VaultType = "personal" | "shared" | "everyone";

export type VaultPermission =
  | "view"
  | "edit" // create, edit, archive, delete items
  | "manage"; // manage access + vault settings

export interface Vault extends VaultAttrs {
  id: string;
  type: VaultType;
  /** the closest of the three earlier levels (older apps read this); use `permissions` */
  permission: VaultPermission;
  /** my effective permissions in the vault: a bitmask of PERM flags (see permissions.ts; use vaultCan/vaultPermissions) */
  permissions?: number;
  createdAt: number;
  updatedAt: number;
  /** number of people with access (from the server) */
  memberCount: number;
  /** shown while the owner is in Travel Mode */
  travelSafe: boolean;
}

export type GeneratorMode = "random" | "memorable" | "pin";
export type WordSeparator = "hyphen" | "space" | "period" | "comma" | "underscore" | "digits" | "digitsSymbols";

export interface GeneratorOptions {
  mode: GeneratorMode;
  length: number; // random: 8–100, pin: 3–12
  digits: boolean;
  symbols: boolean;
  words: number; // memorable: 3–15
  separator: WordSeparator;
  capitalize: boolean;
  fullWords: boolean;
}

export type WatchtowerKind =
  | "compromised"
  | "vulnerable"
  | "reused"
  | "weak"
  | "unsecured"
  | "twoFactor"
  | "expiring"
  | "duplicate";

// ───────────────────────────── Server / API shapes ─────────────────────────────

export type AccountType = "individual" | "family" | "business";
export type UserRole = "owner" | "admin" | "member" | "guest";
/** invited = accepted an invitation, waiting for confirmation; recovery = recovery started by an admin;
 *  recovery_pending = new keys created, waiting for an admin to complete recovery */
export type UserState = "active" | "invited" | "suspended" | "recovery" | "recovery_pending";
export type AuthMethod = "password" | "sso";

export interface AccountInfo {
  id: string;
  name: string;
  type: AccountType;
  domain: string;
  createdAt: number;
}

export interface UserInfo {
  id: string;
  accountId: string;
  email: string;
  name: string;
  avatarColor: string;
  role: UserRole;
  state: UserState;
  createdAt: number;
  lastAuthAt: number | null;
  authMethod: AuthMethod;
  mfaEnabled: boolean;
  travelMode: boolean;
  /** Travel Mode was turned on by an owner or administrator, and only another one can turn it off */
  travelManaged?: boolean;
}

export interface MemberInfo extends UserInfo {
  publicKey: PublicKeyJwk | null;
}

export interface VaultRecord {
  id: string;
  type: VaultType;
  encAttrs: EncBlob;
  /** vault key wrapped to my public key, or (when `via` is set) to the group's public key */
  encVaultKey: string;
  /** the closest of the three earlier levels, for older apps */
  permission: VaultPermission;
  /** effective permissions (PERM bitmask, see permissions.ts); missing from older servers */
  permissions?: number;
  memberCount: number;
  createdAt: number;
  updatedAt: number;
  travelSafe: boolean;
  /** whether the account recovery key can open this vault (clients add it when missing) */
  recoveryWrapped: boolean;
  /** access through a group: the group key is wrapped to me, the group's private key is encrypted with the group key */
  via?: { groupId: string; encGroupKey: string; groupEncPrivateKey: EncBlob };
}

export interface ItemRecord {
  id: string;
  vaultId: string;
  enc: EncBlob;
  state: ItemState;
  version: number;
  updatedAt: number;
  deleted: boolean;
}

export interface SessionInfo {
  token: string;
  user: UserInfo;
  account: AccountInfo;
  keyset: Keyset;
  /**
   * Opaque value that changes whenever the account's password, Secret Key or keys are replaced. Clients keep it and
   * send it to srpStart, which then says when this device's sign-in details are out of date. Older servers omit it.
   */
  credentialStamp?: string;
}

export interface SyncResponse {
  serverTime: number;
  vaults: VaultRecord[];
  items: ItemRecord[];
  travelMode: boolean;
  /** account recovery public key (family/business accounts) */
  recoveryPublicKey: PublicKeyJwk | null;
  /** my collections (encrypted with my account key, see collections.ts); missing from older servers */
  collections?: CollectionRecord[];
}

export interface MfaChallenge {
  mfaRequired: true;
  mfaToken: string;
  /** server proof, checked by the client before continuing */
  M2: string;
  /** which second factors this account has (older servers: authenticator app only) */
  methods?: MfaMethods;
}

/** Second factors set up for an account. Two-factor recovery codes always work when any of them is on. */
export interface MfaMethods {
  totp: boolean;
  securityKeys: number;
  /** Duo is required by the account and can be used as this person's second factor */
  duo?: boolean;
}

export interface ShareRecord {
  id: string;
  enc: EncBlob;
  expiresAt: number;
  oneTime: boolean;
  views: number;
  emails: string[];
  sharedBy: string;
  createdAt: number;
}

export interface ActivityEntry {
  id: string;
  userId: string | null;
  userName: string | null;
  action: string;
  targetType: string | null;
  targetId: string | null;
  details: Record<string, unknown>;
  ip: string | null;
  createdAt: number;
}

export interface GroupInfo {
  id: string;
  name: string;
  description: string;
  builtin: boolean;
  memberIds: string[];
  createdAt: number;
  /** groups with keys can be given access to vaults */
  publicKey: PublicKeyJwk | null;
  encPrivateKey: EncBlob | null;
  /** the group key wrapped to the requesting admin, if they hold it */
  myEncGroupKey: string | null;
  /** people who hold the group key (members + managers) */
  keyHolderIds: string[];
  vaultIds: string[];
  /** created by the identity provider through SCIM, which manages its members (docs/scim.md) */
  scimManaged?: boolean;
}

export interface DeviceInfo {
  id: string;
  name: string;
  state: "trusted" | "pending" | "approved";
  /** legacy (unauthenticated) approval only; requests made with code-checked linking have none */
  publicKey: PublicKeyJwk | null;
  createdAt: number;
  lastUsedAt: number | null;
  /** IP address the request came from (pending requests) */
  ip?: string | null;
  /** a code-checked approval is in progress (see device-link.ts) */
  linking?: boolean;
}

export interface SsoConfig {
  enabled: boolean;
  issuer: string;
  clientId: string;
  /** write-only: the server never returns it */
  clientSecret?: string;
  hasClientSecret?: boolean;
  /** people who sign in with SSO can't use an account password */
  enforce: boolean;
  buttonLabel: string;
}

export interface InvitationInfo {
  id: string;
  email: string;
  role: UserRole;
  invitedBy: string;
  createdAt: number;
  acceptedAt: number | null;
  token?: string;
}

export interface DeviceSession {
  id: string;
  deviceName: string;
  createdAt: number;
  lastSeenAt: number;
  ip: string | null;
  current: boolean;
}

export interface Policies {
  minPasswordLength: number;
  /** members must turn on two-factor authentication before they can use their vaults */
  requireTwoFactor: boolean;
  autoLockMinutes: number;
  allowItemSharing: boolean;
  maxShareDays: number;
  allowExport: boolean;
  /** apps may show websites' own logos, fetched through this server (which then sees those websites' names) */
  websiteIcons: boolean;
  /** apps report when items are opened, revealed, copied or filled (ids and actions only), for reports and the Events API */
  itemUsageReporting: boolean;
  /** people may sign in and unlock with passkeys added to their account (missing from older servers) */
  passkeySignIn: boolean;
  /** people may appoint trusted contacts who can get into their account after a wait (missing from older servers) */
  emergencyAccess: boolean;
}

export const DEFAULT_POLICIES: Policies = {
  minPasswordLength: 10,
  requireTwoFactor: false,
  autoLockMinutes: 10,
  allowItemSharing: true,
  maxShareDays: 30,
  allowExport: true,
  websiteIcons: true,
  itemUsageReporting: true,
  passkeySignIn: true,
  emergencyAccess: true,
};

// ───────────────────────────── account security (device linking, recovery codes, security keys) ─────────────────────────────

/** Why the server ended a session; clients show it and, for `wipe`, delete what they keep for the account. */
export type SessionEndReason = "signed_out_elsewhere" | "device_removed" | "password_changed" | "secret_key_changed" | "recovered" | "two_factor_reset";

/** Kinds of credential change reported by srpStart for an out-of-date device (see SessionInfo.credentialStamp). */
export type CredentialChange = "password" | "secret_key" | "recovery";

/** A code-checked device link round, as the server relays it (see device-link.ts). */
export interface DeviceLinkRound {
  round: number;
  /** approver's first message */
  a: { y: string; nonce: string; kem: string } | null;
  /** new device's reply */
  b: { y: string; confirm: string; kem: string } | null;
  /** approver's confirmation + encrypted account key */
  final: { confirm: string; payload: EncBlob } | null;
  failures: number;
  maxFailures: number;
  expiresAt: number;
  approver: { kind: "device" | "admin"; name: string } | null;
}

export interface SecurityKeyInfo {
  id: string;
  name: string;
  createdAt: number;
  lastUsedAt: number | null;
  /** a synced passkey (backup eligible) rather than a hardware key */
  synced: boolean;
  transports: string[];
}

export interface RecoveryCodeStatus {
  createdAt: number;
  lastUsedAt: number | null;
  /** hours a recovery waits (any sign-in cancels it); 0 = no wait */
  delayHours: number;
}

/** A passkey that signs in to and unlocks the account (see account-passkey.ts). */
export interface AccountPasskeyInfo {
  id: string;
  name: string;
  createdAt: number;
  lastUsedAt: number | null;
  /** synced between the person's devices (backup eligible) rather than bound to one authenticator */
  synced: boolean;
}

/** Duo settings as administrators see them; the client secret is never sent back. */
export interface DuoConfig {
  enabled: boolean;
  clientId: string;
  /** e.g. api-xxxxxxxx.duosecurity.com */
  apiHost: string;
  hasClientSecret?: boolean;
  clientSecret?: string;
  /** where Duo sends the browser back after the prompt */
  redirectUri?: string;
}
