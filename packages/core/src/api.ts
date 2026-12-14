import { t } from "./i18n/index.ts";
import type { EncBlob, Keyset, PublicKeyJwk } from "./crypto.ts";
import type { AuthenticationResponseJSON, CreationOptionsJSON, RegistrationResponseJSON, RequestOptionsJSON } from "./webauthn.ts";
import type { LinkMessageA, LinkMessageB, LinkMessageFinal } from "./device-link.ts";
import type { RecoveryCodeSetup } from "./recovery-code.ts";
import type { Breach } from "./watchtower.ts";
import type { CollectionRecord } from "./collections.ts";
import type { ApiTokenScope, EventPage, EventStream, EventTokenInfo, EventsIntrospection, ItemUsageAction, ItemUsageReport, StorageDetails } from "./events.ts";
import type {
  AccountPasskeyInfo,
  DuoConfig,
  AccountInfo,
  AuthMethod,
  CredentialChange,
  DeviceInfo,
  DeviceLinkRound,
  MfaChallenge,
  MfaMethods,
  RecoveryCodeStatus,
  SecurityKeyInfo,
  SsoConfig,
  AccountType,
  ActivityEntry,
  DeviceSession,
  GroupInfo,
  InvitationInfo,
  ItemRecord,
  ItemState,
  MemberInfo,
  Policies,
  SessionInfo,
  ShareRecord,
  SyncResponse,
  UserInfo,
  UserRole,
  UserState,
  VaultPermission,
  VaultRecord,
  VaultType,
} from "./types.ts";
import type { ScimAdminInfo, ScimPending, ScimSettings, ScimTokenInfo } from "./scim.ts";

export class ApiError extends Error {
  status: number;
  code: string;
  data?: unknown;
  constructor(status: number, code: string, message: string, data?: unknown) {
    super(message);
    this.status = status;
    this.code = code;
    this.data = data;
  }
}

export interface ApiClientOptions {
  /** e.g. "https://vault.example.com". Empty for same-origin (web app). */
  baseUrl?: string;
  /** Bearer token for non-browser clients. The web app relies on the httpOnly cookie instead. */
  token?: string | null;
  fetch?: typeof fetch;
  onUnauthorized?: () => void;
}

export interface SignupRequest {
  account?: { name: string; type: AccountType };
  inviteToken?: string;
  user: { name: string; email: string };
  salt: string;
  iterations: number;
  /** SRP verifier (hex) */
  verifier: string;
  keyset: Keyset;
  vault: { id: string; encAttrs: EncBlob; encVaultKey: string };
  deviceName: string;
  /** proof that the email address was confirmed (POST /api/auth/signup/email/verify); not needed with an invitation */
  emailToken?: string;
}

/** Attachment storage for an account, in bytes; `limit` null means unlimited. */
export interface StorageUsage {
  used: number;
  limit: number | null;
}

/** What this server allows for new accounts. */
export interface SignupConfig {
  /** false: new accounts only with an invitation (the very first account on a server is always allowed) */
  open: boolean;
  /** new accounts must confirm their email address with a code */
  emailVerification: boolean;
}

/** A completed SRP proof, used to sign in and to re-authenticate sensitive changes. */
export interface SrpProof {
  handshakeId: string;
  A: string;
  M1: string;
}

export interface SrpStart {
  handshakeId: string;
  salt: string;
  iterations: number;
  B: string;
  authMethod: AuthMethod;
  /** the `stamp` sent is from before a credential change (see SessionInfo.credentialStamp) */
  credentialsChanged?: { kind: CredentialChange; at: number };
}

/** A second factor for sign-in (or a recovery): an authenticator-app code, a two-factor recovery code, or a security key. */
export interface SecondFactor {
  code?: string;
  recoveryCode?: string;
  webauthn?: AuthenticationResponseJSON;
  /** the `duoTx` from duoStart; the server answers 409 `duo_pending` until the Duo prompt is finished */
  duo?: string;
}

/** Recovery with a recovery code, after the emailed code and the code's SRP proof checked out. */
export type RecoveryCodeVerified =
  | { M2: string; waiting: true; readyAt: number }
  | { M2: string; mfaRequired: true; mfaToken: string; methods: MfaMethods }
  | { M2: string; ready: true; token: string; encSymKey: EncBlob; keyset: Keyset };

export interface GroupAccessEntry {
  groupId: string;
  name: string;
  /** the closest earlier level, for older apps */
  permission: VaultPermission;
  /** PERM bitmask (see permissions.ts); missing from older servers */
  permissions?: number;
  memberCount: number;
}

/** A grant: send `permissions` (PERM bitmask); `permission` alone (view/edit/manage) is what older apps send. */
export interface VaultGrant {
  encVaultKey: string;
  permissions?: number;
  permission?: VaultPermission;
}

export interface RecoveryKeys {
  publicKey: PublicKeyJwk | null;
  encPrivateKey: EncBlob | null;
  /** recovery key (AES) wrapped to me, if I'm an owner/admin who holds it */
  myEncKey: string | null;
  holderIds: string[];
}

export interface MemberRecoveryMaterial {
  user: UserInfo;
  publicKey: PublicKeyJwk;
  /** vault keys wrapped with the recovery public key, for vaults this person could access directly */
  vaults: { vaultId: string; encVaultKey: string; permission: VaultPermission }[];
  /** groups whose key this person held */
  groupIds: string[];
  wasRecoveryHolder: boolean;
}

export interface VaultAccessEntry {
  userId: string;
  name: string;
  email: string;
  avatarColor: string;
  /** the closest earlier level, for older apps */
  permission: VaultPermission;
  /** PERM bitmask (see permissions.ts); missing from older servers */
  permissions?: number;
  role?: UserRole;
}

export interface AdminVault {
  id: string;
  type: VaultType;
  encAttrs: EncBlob;
  encVaultKey: string | null;
  memberCount: number;
  itemCount: number;
  createdAt: number;
  updatedAt: number;
}

export interface AdminOverview {
  account: AccountInfo;
  counts: { members: number; pending: number; invited: number; suspended: number; vaults: number; items: number; groups: number; shares: number; guests?: number };
  recentActivity: ActivityEntry[];
}

export interface AdminReports {
  signins: { day: string; count: number; failed: number }[];
  members: { id: string; name: string; email: string; role: UserRole; state: UserState; lastAuthAt: number | null; vaults: number; sessions: number }[];
  vaults: { id: string; type: VaultType; items: number; members: number; updatedAt: number }[];
  shares: { created: number; viewed: number; active: number };
  /** reported by apps (see events.ts), last 30 days; missing from older servers */
  itemUsage?: {
    byAction: Partial<Record<ItemUsageAction, number>>;
    topItems: { itemId: string; vaultId: string; count: number; lastAt: number }[];
    byMember: { userId: string; count: number; lastAt: number }[];
  };
}

export interface ServiceAccountInfo {
  id: string;
  name: string;
  email: string;
  createdAt: number;
  lastAuthAt: number | null;
  vaults: number;
}

export class ApiClient {
  baseUrl: string;
  token: string | null;
  private f: typeof fetch;
  private onUnauthorized?: () => void;

  constructor(o: ApiClientOptions = {}) {
    this.baseUrl = (o.baseUrl ?? "").replace(/\/$/, "");
    this.token = o.token ?? null;
    this.f = o.fetch ?? ((...a) => fetch(...a));
    this.onUnauthorized = o.onUnauthorized;
  }

  private async req<T>(method: string, path: string, body?: unknown, raw?: BodyInit): Promise<T> {
    const headers: Record<string, string> = { "x-opw-client": "1" };
    if (this.token) headers.authorization = `Bearer ${this.token}`;
    if (body !== undefined) headers["content-type"] = "application/json";
    if (raw !== undefined) headers["content-type"] = "application/octet-stream";
    const res = await this.f(this.baseUrl + path, {
      method,
      headers,
      body: raw ?? (body !== undefined ? JSON.stringify(body) : undefined),
      credentials: "same-origin",
      cache: "no-store",
    });
    if (!res.ok) {
      let data: { error?: string; code?: string } & Record<string, unknown> = {};
      try {
        data = await res.json();
      } catch {
        /* not json */
      }
      if (res.status === 401 && this.onUnauthorized && !path.startsWith("/api/auth/")) this.onUnauthorized();
      throw new ApiError(res.status, data.code ?? "error", data.error ? t(data.error) : res.statusText, data);
    }
    const ct = res.headers.get("content-type") ?? "";
    if (ct.includes("application/json")) return (await res.json()) as T;
    if (ct.includes("application/octet-stream")) return new Uint8Array(await res.arrayBuffer()) as T;
    return undefined as T;
  }

  // ── auth ─────────────────────────────────────────
  /** `stamp`: the credentialStamp this device kept from its last sign-in, if any */
  srpStart(email: string, stamp?: string | null) {
    return this.req<SrpStart>("POST", "/api/auth/srp/start", stamp ? { email, stamp } : { email });
  }
  srpVerify(body: SrpProof & { deviceName: string }) {
    return this.req<(SessionInfo & { M2: string }) | MfaChallenge>("POST", "/api/auth/srp/verify", body);
  }
  mfaVerify(body: { mfaToken: string } & SecondFactor) {
    return this.req<SessionInfo>("POST", "/api/auth/mfa", body);
  }
  /** WebAuthn request options for a pending two-factor challenge (sign-in or recovery) */
  mfaWebauthnOptions(mfaToken: string) {
    return this.req<RequestOptionsJSON>("POST", "/api/auth/mfa/webauthn", { mfaToken });
  }
  /** Duo Universal Prompt for a pending two-factor challenge: open `url` in a browser, then retry mfaVerify with `duo: duoTx` */
  duoStart(mfaToken: string) {
    return this.req<{ url: string; duoTx: string }>("POST", "/api/auth/mfa/duo", { mfaToken });
  }
  /** recovery code, step 1: emails a 6-digit code to the account's address (the answer looks the same for unknown codes) */
  recoveryCodeStart(body: { email: string; codeId: string }) {
    return this.req<{ attemptId: string; B: string }>("POST", "/api/auth/recovery-code/start", body);
  }
  /** recovery code, step 2: the emailed code and an SRP proof of the recovery code */
  recoveryCodeVerify(body: { attemptId: string; emailCode: string; A: string; M1: string }) {
    return this.req<RecoveryCodeVerified>("POST", "/api/auth/recovery-code/verify", body);
  }
  /** recovery code, step 2b: the second factor, when the account has two-factor authentication */
  recoveryCodeMfa(body: { attemptId: string; mfaToken: string } & SecondFactor) {
    return this.req<{ ready: true; token: string; encSymKey: EncBlob; keyset: Keyset }>("POST", "/api/auth/recovery-code/mfa", body);
  }
  /** recovery code, step 3: new password + Secret Key (the account key re-wrapped); signs this device in */
  recoveryCodeComplete(body: { attemptId: string; token: string; salt: string; iterations: number; verifier: string; encSymKey: EncBlob; deviceName: string }) {
    return this.req<SessionInfo>("POST", "/api/auth/recovery-code/complete", body);
  }
  signupConfig() {
    return this.req<SignupConfig>("GET", "/api/auth/signup");
  }
  /** sign-up, step 1: emails a 6-digit code to the address */
  signupEmail(email: string) {
    return this.req<{ verificationId: string; expiresAt: number }>("POST", "/api/auth/signup/email", { email });
  }
  /** sign-up, step 2: exchanges the code for the token the signup request needs */
  signupEmailVerify(verificationId: string, code: string) {
    return this.req<{ emailToken: string }>("POST", "/api/auth/signup/email/verify", { verificationId, code });
  }
  signup(body: SignupRequest) {
    return this.req<SessionInfo>("POST", "/api/auth/signup", body);
  }
  signout() {
    return this.req<void>("POST", "/api/auth/signout");
  }
  invitation(token: string) {
    return this.req<{ email: string; accountName: string; invitedBy: string; role: UserRole; sso: boolean; ssoEnforced: boolean }>("GET", `/api/auth/invitation?token=${encodeURIComponent(token)}`);
  }
  /** account recovery, step 2: the person sets a new password + Secret Key from the emailed link */
  recoveryInfo(token: string) {
    return this.req<{ email: string; name: string; accountName: string }>("GET", `/api/auth/recovery?token=${encodeURIComponent(token)}`);
  }
  recoverySubmit(body: { token: string; salt: string; iterations: number; verifier: string; keyset: Keyset }) {
    return this.req<void>("POST", "/api/auth/recovery", body);
  }
  ssoSignupComplete(body: { keyset: Keyset; vault: SignupRequest["vault"]; device: { name: string; encSymKey: EncBlob }; recoveryEncSymKey: string | null }) {
    return this.req<SessionInfo & { deviceId: string }>("POST", "/api/auth/sso/signup", body);
  }

  // ── me ─────────────────────────────────────────
  me() {
    return this.req<{
      user: UserInfo;
      account: AccountInfo;
      keyset: Keyset;
      policies: Policies;
      mfaSetupRequired: boolean;
      /** second factors set up; older servers omit it */
      mfa?: MfaMethods;
      recoveryPublicKey: PublicKeyJwk | null;
      sso: { enabled: boolean; buttonLabel: string };
      /** attachment storage for the whole account (bytes); limit null = unlimited. Older servers omit it. */
      storage?: StorageUsage;
    }>("GET", "/api/me");
  }
  /** Turning Travel Mode off needs a fresh sign-in in the same request: `proof` (SRP) and `otp` when two-factor is on. */
  /** Turning Travel Mode off needs `proof` (and `otp` or `webauthn` when two-factor is on). */
  updateMe(body: { name?: string; avatarColor?: string; travelMode?: boolean; proof?: SrpProof; otp?: string; webauthn?: AuthenticationResponseJSON; duo?: string }) {
    return this.req<UserInfo>("PATCH", "/api/me", body);
  }
  /** Returns this device's new credential stamp (older servers return nothing). */
  changePassword(body: { proof: SrpProof; salt: string; iterations: number; verifier: string; encSymKey: EncBlob }) {
    return this.req<{ credentialStamp?: string } | undefined>("POST", "/api/me/password", body);
  }
  /** New Secret Key: new salt/verifier and the account key re-wrapped; ends every other session. Returns the new stamp. */
  regenerateSecretKey(body: { proof: SrpProof; salt: string; iterations: number; verifier: string; encSymKey: EncBlob }) {
    return this.req<{ credentialStamp: string }>("POST", "/api/me/secret-key", body);
  }
  recoveryCode() {
    return this.req<{ available: boolean; code: RecoveryCodeStatus | null }>("GET", "/api/me/recovery-code");
  }
  /** create or replace the recovery code (needs the account password) */
  setRecoveryCode(body: { proof: SrpProof; delayHours: number } & RecoveryCodeSetup) {
    return this.req<RecoveryCodeStatus>("PUT", "/api/me/recovery-code", body);
  }
  deleteRecoveryCode(proof: SrpProof) {
    return this.req<void>("DELETE", "/api/me/recovery-code", { proof });
  }
  /** WebAuthn options for confirming "turn off Travel Mode" with a security key. */
  travelSecurityKeyOptions() {
    return this.req<RequestOptionsJSON>("POST", "/api/me/travel/webauthn");
  }
  securityKeys() {
    return this.req<SecurityKeyInfo[]>("GET", "/api/me/mfa/webauthn");
  }
  securityKeyOptions() {
    return this.req<CreationOptionsJSON>("POST", "/api/me/mfa/webauthn/options");
  }
  /** `recoveryCodes` when this turned two-factor authentication on */
  addSecurityKey(name: string, credential: RegistrationResponseJSON) {
    return this.req<{ key: SecurityKeyInfo; recoveryCodes: string[] | null }>("POST", "/api/me/mfa/webauthn", { name, credential });
  }
  renameSecurityKey(id: string, name: string) {
    return this.req<SecurityKeyInfo>("PATCH", `/api/me/mfa/webauthn/${encodeURIComponent(id)}`, { name });
  }
  removeSecurityKey(id: string, proof: SrpProof) {
    return this.req<void>("DELETE", `/api/me/mfa/webauthn/${encodeURIComponent(id)}`, { proof });
  }
  /** Empties this browser's HTTP cache for the server (Clear-Site-Data), e.g. cached website logos when Travel Mode turns on. */
  clearHttpCache() {
    return this.req<void>("POST", "/api/me/clear-cache");
  }
  deleteMe(proof?: SrpProof) {
    return this.req<void>("DELETE", "/api/me", { proof });
  }
  sessions() {
    return this.req<DeviceSession[]>("GET", "/api/me/sessions");
  }
  /** `forget`: also tell that device to delete its offline copy and saved sign-in details the next time it connects */
  revokeSession(id: string, forget = false) {
    return this.req<void>("DELETE", `/api/me/sessions/${id}${forget ? "?forget=1" : ""}`);
  }
  members() {
    return this.req<MemberInfo[]>("GET", "/api/members");
  }
  mfaSetup() {
    return this.req<{ secret: string; uri: string }>("POST", "/api/me/mfa/setup");
  }
  mfaEnable(code: string) {
    return this.req<{ recoveryCodes: string[] }>("POST", "/api/me/mfa/enable", { code });
  }
  mfaDisable(code: string) {
    return this.req<void>("POST", "/api/me/mfa/disable", { code });
  }
  /** confirmed with an app code, or (accounts with only security keys) the account password */
  mfaRecoveryCodes(confirm: string | { proof: SrpProof }) {
    return this.req<{ recoveryCodes: string[] }>("POST", "/api/me/mfa/recovery-codes", typeof confirm === "string" ? { code: confirm } : confirm);
  }
  /** SSO device trust */
  devices() {
    return this.req<DeviceInfo[]>("GET", "/api/me/devices");
  }
  /** A new SSO device asks to be linked (code-checked: no public key). */
  registerDevice(body: { name: string; publicKey?: PublicKeyJwk }) {
    return this.req<{ id: string }>("POST", "/api/me/devices", body);
  }
  deviceKey(id: string) {
    return this.req<{ state: DeviceInfo["state"]; encSymKey: EncBlob | null; encSymKeyForDevice: string | null; link?: DeviceLinkRound | null; mine?: boolean }>("GET", `/api/me/devices/${id}`);
  }
  /** approving device: starts a link round (a new round replaces an unfinished one of mine) */
  linkStart(id: string, a: LinkMessageA) {
    return this.req<DeviceLinkRound>("POST", `/api/me/devices/${id}/link`, { a });
  }
  linkStatus(id: string) {
    return this.req<DeviceLinkRound>("GET", `/api/me/devices/${id}/link`);
  }
  /** new device: its reply for the current round */
  linkReply(id: string, round: number, b: LinkMessageB) {
    return this.req<DeviceLinkRound>("PUT", `/api/me/devices/${id}/link`, { round, b });
  }
  /** approving device: the reply checked out — send the confirmation and the encrypted account key */
  linkConfirm(id: string, round: number, final: LinkMessageFinal) {
    return this.req<void>("POST", `/api/me/devices/${id}/link/confirm`, { round, final });
  }
  /** approving device: stop (no failure counted) */
  linkAbandon(id: string) {
    return this.req<void>("DELETE", `/api/me/devices/${id}/link`);
  }
  /** approving device: the reply didn't check out (wrong code, or tampering) */
  linkFail(id: string, round: number) {
    return this.req<DeviceLinkRound | null>("POST", `/api/me/devices/${id}/link/fail`, { round });
  }
  approveDevice(id: string, encSymKeyForDevice: string) {
    return this.req<void>("POST", `/api/me/devices/${id}/approve`, { encSymKeyForDevice });
  }
  finalizeDevice(id: string, encSymKey: EncBlob) {
    return this.req<void>("POST", `/api/me/devices/${id}/finalize`, { encSymKey });
  }
  removeDevice(id: string) {
    return this.req<void>("DELETE", `/api/me/devices/${id}`);
  }

  // ── vaults & items ─────────────────────────────────
  sync(since?: number) {
    return this.req<SyncResponse>("GET", `/api/sync${since ? `?since=${since}` : ""}`);
  }
  createVault(body: { id: string; type: VaultType; encAttrs: EncBlob; encVaultKey: string; recoveryEncVaultKey?: string | null }) {
    return this.req<VaultRecord>("POST", "/api/vaults", body);
  }
  updateVault(id: string, body: { encAttrs?: EncBlob; travelSafe?: boolean }) {
    return this.req<VaultRecord>("PATCH", `/api/vaults/${id}`, body);
  }
  deleteVault(id: string) {
    return this.req<void>("DELETE", `/api/vaults/${id}`);
  }
  vaultAccess(id: string) {
    return this.req<VaultAccessEntry[]>("GET", `/api/vaults/${id}/access`);
  }
  grantVault(id: string, body: VaultGrant & { userId: string }) {
    return this.req<void>("PUT", `/api/vaults/${id}/access`, body);
  }
  revokeVault(id: string, userId: string) {
    return this.req<void>("DELETE", `/api/vaults/${id}/access?userId=${encodeURIComponent(userId)}`);
  }
  vaultGroupAccess(id: string) {
    return this.req<GroupAccessEntry[]>("GET", `/api/vaults/${id}/groups`);
  }
  grantVaultGroup(id: string, body: VaultGrant & { groupId: string }) {
    return this.req<void>("PUT", `/api/vaults/${id}/groups`, body);
  }
  revokeVaultGroup(id: string, groupId: string) {
    return this.req<void>("DELETE", `/api/vaults/${id}/groups?groupId=${encodeURIComponent(groupId)}`);
  }
  /** add the vault key wrapped with the account recovery public key */
  addVaultRecovery(id: string, encVaultKey: string) {
    return this.req<void>("PUT", `/api/vaults/${id}/recovery`, { encVaultKey });
  }
  /** groups that can be given vault access (with public keys) */
  shareableGroups() {
    return this.req<{ id: string; name: string; publicKey: PublicKeyJwk; memberCount: number }[]>("GET", "/api/groups");
  }
  /**
   * `fileIds`: the attachments the item uses (current version and history, see itemFileIds), so the server can
   * delete them with the item. `import`: the save is part of an import (needs Import items).
   */
  putItem(id: string, body: { vaultId: string; enc: EncBlob; state: ItemState; trashedAt: number | null; baseVersion: number; fileIds?: string[]; import?: boolean }) {
    return this.req<ItemRecord>("PUT", `/api/items/${id}`, body);
  }
  deleteItem(id: string) {
    return this.req<void>("DELETE", `/api/items/${id}`);
  }

  // ── files ─────────────────────────────────────────
  /** Throws ApiError 413 `quota_exceeded` (data.storage) when the account's attachment storage is full. */
  uploadFile(vaultId: string, bytes: Uint8Array<ArrayBuffer>, itemId?: string) {
    const q = `vaultId=${encodeURIComponent(vaultId)}${itemId ? `&itemId=${encodeURIComponent(itemId)}` : ""}`;
    return this.req<{ id: string; size: number; storage?: StorageUsage }>("POST", `/api/files?${q}`, undefined, bytes);
  }
  /** Attachment storage used by the account and its limit. */
  storage() {
    return this.req<StorageUsage>("GET", "/api/files");
  }
  downloadFile(id: string) {
    return this.req<Uint8Array<ArrayBuffer>>("GET", `/api/files/${id}`);
  }
  deleteFile(id: string) {
    return this.req<void>("DELETE", `/api/files/${id}`);
  }

  // ── sharing ─────────────────────────────────────────
  /** `tokenHash` (hex sha256 of the retrieval token, see deriveShareSecret) makes a format-2 link; leave it out only for format 1 */
  createShare(body: { id: string; vaultId: string; itemId: string; enc: EncBlob; expiresAt: number; oneTime: boolean; emails: string[]; tokenHash?: string }) {
    return this.req<ShareRecord>("POST", "/api/shares", body);
  }
  /**
   * Opens a shared item with the link's retrieval token (in the body, never the URL). Email-restricted links: the
   * first call with `email` sends a code, the second with `email` + `code` returns the item.
   */
  openShare(id: string, token: string | null, email?: string, code?: string) {
    return this.req<ShareRecord>("POST", `/api/shares/${encodeURIComponent(id)}/open`, { token, ...(email ? { email } : {}), ...(code ? { code } : {}) });
  }
  /** Format-1 links only (no retrieval token): fetch by id. Prefer openShare. */
  getShare(id: string, email?: string, code?: string) {
    const q = new URLSearchParams();
    if (email) q.set("email", email);
    if (code) q.set("code", code);
    const qs = q.toString();
    return this.req<ShareRecord>("GET", `/api/shares/${id}${qs ? "?" + qs : ""}`);
  }
  myShares() {
    return this.req<{ id: string; itemId: string; views: number; expiresAt: number; oneTime: boolean; revoked: boolean }[]>("GET", "/api/shares");
  }
  revokeShare(id: string) {
    return this.req<void>("DELETE", `/api/shares/${id}`);
  }

  // ── watchtower ─────────────────────────────────────────
  breaches() {
    return this.req<Breach[]>("GET", "/api/watchtower/breaches");
  }

  // ── admin console ─────────────────────────────────────────
  adminOverview() {
    return this.req<AdminOverview>("GET", "/api/admin/overview");
  }
  adminMembers() {
    return this.req<MemberInfo[]>("GET", "/api/admin/members");
  }
  /** `travelManaged`: only an owner or administrator other than the person can turn their Travel Mode off. */
  updateMember(id: string, body: { role?: UserRole; state?: "active" | "suspended"; name?: string; travelMode?: boolean; travelManaged?: boolean; proof?: SrpProof; otp?: string }) {
    return this.req<UserInfo>("PATCH", `/api/admin/members/${id}`, body);
  }
  confirmMember(id: string, grants: (VaultGrant & { vaultId: string })[], groupKeys: { groupId: string; encGroupKey: string }[] = []) {
    return this.req<UserInfo>("POST", `/api/admin/members/${id}/confirm`, { grants, groupKeys });
  }
  removeMember(id: string) {
    return this.req<void>("DELETE", `/api/admin/members/${id}`);
  }
  memberVaults(id: string) {
    return this.req<{ vaultId: string; permission: VaultPermission; permissions?: number }[]>("GET", `/api/admin/members/${id}/vaults`);
  }
  resetMemberMfa(id: string) {
    return this.req<void>("DELETE", `/api/admin/members/${id}/mfa`);
  }
  startMemberRecovery(id: string) {
    return this.req<{ link: string; emailed: boolean }>("POST", `/api/admin/members/${id}/recovery`);
  }
  cancelMemberRecovery(id: string) {
    return this.req<void>("DELETE", `/api/admin/members/${id}/recovery`);
  }
  memberRecoveryMaterial(id: string) {
    return this.req<MemberRecoveryMaterial>("GET", `/api/admin/members/${id}/recovery/complete`);
  }
  completeMemberRecovery(id: string, body: { grants: { vaultId: string; encVaultKey: string }[]; groupKeys: { groupId: string; encGroupKey: string }[]; recoveryKey: string | null }) {
    return this.req<UserInfo>("POST", `/api/admin/members/${id}/recovery/complete`, body);
  }
  /** approve someone's new SSO device using the recovery key */
  memberDevices(id: string) {
    return this.req<(DeviceInfo & { recoveryEncSymKey: string | null; accountPublicKey?: PublicKeyJwk })[]>("GET", `/api/admin/members/${id}/devices`);
  }
  /** @deprecated unauthenticated key wrap; servers now refuse it — use adminLinkStart */
  adminApproveDevice(memberId: string, deviceId: string, encSymKeyForDevice: string) {
    return this.req<void>("POST", `/api/admin/members/${memberId}/devices`, { deviceId, encSymKeyForDevice });
  }
  /** approve someone's new SSO device with the recovery key, over a code-checked link (the admin reads the code to them) */
  adminLinkStart(memberId: string, deviceId: string, a: LinkMessageA) {
    return this.req<DeviceLinkRound>("POST", `/api/admin/members/${memberId}/devices/${deviceId}/link`, { a });
  }
  adminLinkStatus(memberId: string, deviceId: string) {
    return this.req<DeviceLinkRound>("GET", `/api/admin/members/${memberId}/devices/${deviceId}/link`);
  }
  adminLinkConfirm(memberId: string, deviceId: string, round: number, final: LinkMessageFinal) {
    return this.req<void>("POST", `/api/admin/members/${memberId}/devices/${deviceId}/link/confirm`, { round, final });
  }
  adminLinkAbandon(memberId: string, deviceId: string) {
    return this.req<void>("DELETE", `/api/admin/members/${memberId}/devices/${deviceId}/link`);
  }
  adminLinkFail(memberId: string, deviceId: string, round: number) {
    return this.req<DeviceLinkRound | null>("POST", `/api/admin/members/${memberId}/devices/${deviceId}/link/fail`, { round });
  }
  invitations() {
    return this.req<InvitationInfo[]>("GET", "/api/admin/invitations");
  }
  invite(body: { email: string; role: UserRole }) {
    return this.req<InvitationInfo & { token: string; emailed: boolean }>("POST", "/api/admin/invitations", body);
  }
  revokeInvitation(id: string) {
    return this.req<void>("DELETE", `/api/admin/invitations/${id}`);
  }
  groups() {
    return this.req<GroupInfo[]>("GET", "/api/admin/groups");
  }
  createGroup(body: { id: string; name: string; description: string; publicKey: PublicKeyJwk; encPrivateKey: EncBlob; keys: { userId: string; encGroupKey: string }[] }) {
    return this.req<GroupInfo>("POST", "/api/admin/groups", body);
  }
  updateGroup(id: string, body: { name?: string; description?: string; memberIds?: string[]; keys?: { userId: string; encGroupKey: string }[] }) {
    return this.req<GroupInfo>("PATCH", `/api/admin/groups/${id}`, body);
  }
  /** give a group (built-in groups included) its keys for the first time */
  initGroupKeys(id: string, body: { publicKey: PublicKeyJwk; encPrivateKey: EncBlob; keys: { userId: string; encGroupKey: string }[] }) {
    return this.req<GroupInfo>("PUT", `/api/admin/groups/${id}/keys`, body);
  }
  deleteGroup(id: string) {
    return this.req<void>("DELETE", `/api/admin/groups/${id}`);
  }
  recoveryKeys() {
    return this.req<RecoveryKeys>("GET", "/api/admin/recovery");
  }
  /** create the account recovery keys (once), or share the recovery key with more owners/admins */
  putRecoveryKeys(body: { publicKey?: PublicKeyJwk; encPrivateKey?: EncBlob; keys: { userId: string; encKey: string }[] }) {
    return this.req<RecoveryKeys>("PUT", "/api/admin/recovery", body);
  }
  adminVaults() {
    return this.req<AdminVault[]>("GET", "/api/admin/vaults");
  }
  activity(q: { before?: number; limit?: number; action?: string; userId?: string } = {}) {
    const p = new URLSearchParams(Object.entries(q).filter(([, v]) => v != null && v !== "").map(([k, v]) => [k, String(v)]));
    return this.req<ActivityEntry[]>("GET", `/api/admin/activity?${p}`);
  }
  reports() {
    return this.req<AdminReports>("GET", "/api/admin/reports");
  }
  policies() {
    return this.req<Policies>("GET", "/api/admin/policies");
  }
  updatePolicies(p: Partial<Policies>) {
    return this.req<Policies>("PUT", "/api/admin/policies", p);
  }
  updateAccount(body: { name?: string }) {
    return this.req<AccountInfo>("PATCH", "/api/admin/account", body);
  }
  // ── account passkeys (see account-passkey.ts) ──
  accountPasskeys() {
    return this.req<AccountPasskeyInfo[]>("GET", "/api/me/passkeys");
  }
  /** creation options; needs a fresh SRP proof of the account password */
  accountPasskeyOptions(proof: SrpProof) {
    return this.req<{ options: CreationOptionsJSON }>("POST", "/api/me/passkeys/options", { proof });
  }
  /** `encSymKey`: the account key wrapped by a key derived from the passkey's PRF output */
  addAccountPasskey(body: { name: string; credential: RegistrationResponseJSON; encSymKey: EncBlob }) {
    return this.req<AccountPasskeyInfo>("POST", "/api/me/passkeys", body);
  }
  renameAccountPasskey(id: string, name: string) {
    return this.req<AccountPasskeyInfo>("PATCH", `/api/me/passkeys/${encodeURIComponent(id)}`, { name });
  }
  removeAccountPasskey(id: string) {
    return this.req<void>("DELETE", `/api/me/passkeys/${encodeURIComponent(id)}`);
  }
  /** passkey sign-in, step 1: no email needed (the passkey says who it is) */
  passkeyOptions() {
    return this.req<{ challengeId: string; options: RequestOptionsJSON }>("POST", "/api/auth/passkey/options", {});
  }
  /** passkey sign-in, step 2 */
  passkeySignIn(body: { challengeId: string; credential: AuthenticationResponseJSON; deviceName: string; email?: string }) {
    return this.req<(SessionInfo | (MfaChallenge & { methods: MfaMethods })) & { email: string; encSymKey: EncBlob }>("POST", "/api/auth/passkey", body);
  }
  // ── Duo ──
  duoConfig() {
    return this.req<DuoConfig>("GET", "/api/admin/duo");
  }
  updateDuoConfig(body: Partial<DuoConfig>) {
    return this.req<DuoConfig>("PUT", "/api/admin/duo", body);
  }
  testDuo() {
    return this.req<{ ok: boolean }>("POST", "/api/admin/duo/test");
  }
  /** Duo prompt to confirm a sensitive change while signed in (turning Travel Mode off) */
  duoConfirmStart() {
    return this.req<{ url: string; duoTx: string }>("POST", "/api/me/duo");
  }
  duoConfirmStatus(duoTx: string) {
    return this.req<{ status: "pending" | "allow" | "deny" }>("POST", "/api/me/duo", { duoTx });
  }
  integrations() {
    return this.req<{ webhookUrl: string; webhookEvents: string[] }>("GET", "/api/admin/integrations");
  }
  updateIntegrations(body: { webhookUrl: string; webhookEvents: string[] }) {
    return this.req<{ webhookUrl: string; webhookEvents: string[] }>("PUT", "/api/admin/integrations", body);
  }
  sso() {
    return this.req<SsoConfig & { redirectUri: string }>("GET", "/api/admin/sso");
  }
  updateSso(body: Partial<SsoConfig>) {
    return this.req<SsoConfig & { redirectUri: string }>("PUT", "/api/admin/sso", body);
  }
  testSso() {
    return this.req<{ ok: boolean; issuer: string; authorizationEndpoint: string }>("POST", "/api/admin/sso/test");
  }
  serviceAccounts() {
    return this.req<ServiceAccountInfo[]>("GET", "/api/admin/service-accounts");
  }
  createServiceAccount(body: { name: string; email: string; salt: string; iterations: number; verifier: string; keyset: Keyset; role?: "provisioner" }) {
    return this.req<ServiceAccountInfo>("POST", "/api/admin/service-accounts", body);
  }
  deleteServiceAccount(id: string) {
    return this.req<void>("DELETE", `/api/admin/service-accounts/${id}`);
  }

  // ── collections, item usage, attachments bookkeeping, Events API ─────────────────────────────────
  collections() {
    return this.req<CollectionRecord[]>("GET", "/api/collections");
  }
  /** create or update (optimistic concurrency on baseVersion: 0 for a new one) */
  putCollection(id: string, body: { enc: EncBlob; baseVersion: number }) {
    return this.req<CollectionRecord>("PUT", `/api/collections/${encodeURIComponent(id)}`, body);
  }
  deleteCollection(id: string) {
    return this.req<void>("DELETE", `/api/collections/${encodeURIComponent(id)}`);
  }
  /** apps report item usage (ids and actions, never values); dropped when the account turned reporting off */
  reportItemUsage(events: ItemUsageReport[]) {
    return this.req<{ accepted: number }>("POST", "/api/items/usage", { events });
  }
  /** attachment storage of the account, with the part in each vault I can open */
  storageDetails() {
    return this.req<StorageDetails>("GET", "/api/files");
  }
  /**
   * Tells the server which attachments every live item of a vault uses (`refs`: item id → file ids; every item
   * of the vault, as of my last sync at `syncedAt`), so it links them and deletes attachments nothing uses that
   * are older than a day. Needs Delete items in the vault. 409 `stale` when items changed since `syncedAt`.
   */
  reconcileFiles(body: { vaultId: string; syncedAt: number; refs: Record<string, string[]> }) {
    return this.req<{ linked: number; deleted: number; freed: number }>("POST", "/api/files/reconcile", body);
  }
  // ── SCIM provisioning (docs/scim.md) ──
  scimInfo() {
    return this.req<ScimAdminInfo>("GET", "/api/admin/scim");
  }
  saveScimSettings(body: Partial<ScimSettings>) {
    return this.req<ScimSettings>("PUT", "/api/admin/scim", body);
  }
  createScimToken(body: { expiresInDays: number | null }) {
    return this.req<ScimTokenInfo & { token: string }>("POST", "/api/admin/scim/tokens", body);
  }
  revokeScimToken(id: string) {
    return this.req<void>("DELETE", `/api/admin/scim/tokens/${id}`);
  }
  /** the SCIM bridge's work list (provisioner account only) */
  scimPending() {
    return this.req<ScimPending>("GET", "/api/scim/pending");
  }
  eventTokens() {
    return this.req<EventTokenInfo[]>("GET", "/api/admin/events/tokens");
  }
  /** the token is only returned here, once */
  createEventToken(body: { name: string; scopes: ApiTokenScope[]; expiresInDays: number | null }) {
    return this.req<EventTokenInfo & { token: string }>("POST", "/api/admin/events/tokens", body);
  }
  revokeEventToken(id: string) {
    return this.req<void>("DELETE", `/api/admin/events/tokens/${encodeURIComponent(id)}`);
  }
  /** with an Events API token (ApiClientOptions.token) */
  eventsIntrospect() {
    return this.req<EventsIntrospection>("GET", "/api/events");
  }
  /** with an Events API token: one page of a stream (cursor, or a reset with start/end times in ms) */
  events<T = unknown>(stream: EventStream, q: { cursor?: string; limit?: number; startTime?: number; endTime?: number } = {}) {
    const p = new URLSearchParams();
    if (q.cursor) p.set("cursor", q.cursor);
    if (q.limit) p.set("limit", String(q.limit));
    if (q.startTime) p.set("start_time", new Date(q.startTime).toISOString());
    if (q.endTime) p.set("end_time", new Date(q.endTime).toISOString());
    const qs = p.toString();
    return this.req<EventPage<T>>("GET", `/api/events/${stream}${qs ? `?${qs}` : ""}`);
  }
}
