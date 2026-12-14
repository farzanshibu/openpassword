"use client";
import {
  ApiError,
  DEFAULT_POLICIES,
  KeyRing,
  createAccountMaterial,
  decryptFile,
  decryptItem,
  decryptJSON,
  deriveKeys,
  deriveRecoveryCodeKeys,
  encryptBytes,
  exportAesKey,
  generateSecretKey,
  newVaultRecord,
  openRecoveryCodeSymKey,
  parseRecoveryCode,
  passwordMaterial,
  rawSymKey,
  sha256,
  unlockKeyset,
  unlockKeysetWithSymKey,
  unwrapVaultKey,
  vaultAad,
  wrapVaultKey,
  type EncBlob,
  type Item,
  type ItemRecord,
  type PublicKeyJwk,
  type SessionInfo,
  type UnlockedKeyset,
  type VaultAttrs,
  publicKeyFingerprint,
  type FileRef,
} from "@openpassword/core";
import { api, deviceName } from "./client";
import { canonicalKey, type EmergencyData, type EmergencyGrantInfo, type EmergencyList, type RecoveryOverview, type ResetStatus } from "./recovery-types";
import { DEFAULT_VAULT_ATTRS, FriendlyError, activeKnown, adoptCredentials, enterSignedIn, proveIdentity, useVault } from "./vault";
import { getPasskey } from "./webauthn";
import { keyTrust, trustedPublicKey } from "./key-trust";
import { t } from "@openpassword/core";

/** Client side of the "ways back in": overview and tests, emergency access, and starting over. */

async function call<T>(method: string, path: string, body?: unknown): Promise<T> {
  let res: Response;
  try {
    res = await fetch(path, {
      method,
      headers: { "x-opw-client": "1", ...(body !== undefined ? { "content-type": "application/json" } : {}) },
      body: body !== undefined ? JSON.stringify(body) : undefined,
      credentials: "same-origin",
      cache: "no-store",
    });
  } catch {
    throw new FriendlyError(t("Can't reach the server. Check your connection and try again."));
  }
  if (!res.ok) {
    const data = (await res.json().catch(() => ({}))) as { error?: string; code?: string };
    throw new ApiError(res.status, data.code ?? "error", data.error ?? res.statusText, data);
  }
  return res.status === 204 ? (undefined as T) : ((await res.json()) as T);
}

export function friendlier(e: unknown): never {
  if (e instanceof FriendlyError) throw e;
  if (e instanceof ApiError) throw new FriendlyError(e.message);
  if (e instanceof Error && (e.name === "WebAuthnUserError" || e.name === "RecoveryCodeFormatError" || e.name === "PasskeyPrfError")) throw new FriendlyError(e.message);
  console.error(e);
  throw new FriendlyError(t("Something went wrong. Try again."));
}

const guard = async <T>(fn: () => Promise<T>): Promise<T> => {
  try {
    return await fn();
  } catch (e) {
    return friendlier(e);
  }
};

const unlocked = () => {
  const { me, keys } = useVault.getState();
  if (!me || !keys) throw new FriendlyError(t("Unlock OpenPassword first."));
  return { me, keys };
};

export const recoveryOverview = () => guard(() => call<RecoveryOverview>("GET", "/api/me/recovery"));
export const cancelPendingReset = () => guard(() => call<void>("DELETE", "/api/me/recovery/reset"));

// ───────────────────────────── tests ─────────────────────────────

/** Checks an Emergency Kit: does this Secret Key, with this password, open the account? Nothing is changed. */
export function testEmergencyKit(secretKey: string, password: string): Promise<boolean> {
  return guard(async () => {
    const { me } = unlocked();
    const [start, info] = await Promise.all([api.srpStart(me.email), api.me()]);
    const { encKey } = await deriveKeys(password, secretKey, me.email, start.salt, start.iterations);
    try {
      await unlockKeyset(encKey, info.keyset);
      return true;
    } catch {
      return false;
    }
  });
}

export function testRecoveryCode(input: string): Promise<boolean> {
  return guard(async () => {
    const { keys } = unlocked();
    const code = await deriveRecoveryCodeKeys(await parseRecoveryCode(input));
    const r = await call<{ ok: boolean; encSymKey?: EncBlob }>("POST", "/api/me/recovery/check-code", { codeId: code.id });
    if (!r.ok || !r.encSymKey) return false;
    const [a, b] = [await openRecoveryCodeSymKey(code, r.encSymKey), await rawSymKey(keys)];
    return a.length === b.length && a.every((x, i) => x === b[i]);
  });
}

const assertPasskey = async () => {
  const { challengeId, options } = await api.passkeyOptions();
  return { challengeId, credential: (await getPasskey(options)).credential };
};

export const testPasskey = () => guard(async () => (await call<{ name: string }>("POST", "/api/me/recovery/passkey", await assertPasskey())).name);

/**
 * Forgot the account password but signed in with a passkey: a new password and a new Secret Key, confirmed with the
 * passkey. Returns the Secret Key, to put on a new Emergency Kit.
 */
export function resetPasswordWithPasskey(password: string): Promise<string> {
  return guard(async () => {
    const { me, keys } = unlocked();
    const secretKey = generateSecretKey();
    const fresh = await passwordMaterial(me.email, password, secretKey);
    const encSymKey = await encryptBytes(fresh.encKey, await rawSymKey(keys), "OPW-SYM-KEY");
    const passkey = await assertPasskey();
    const material = { salt: fresh.salt, iterations: fresh.iterations, verifier: fresh.verifier, encSymKey };
    const r = await call<{ credentialStamp: string }>("POST", "/api/me/recovery/passkey", { ...passkey, password: material });
    adoptCredentials(secretKey, r.credentialStamp, { salt: fresh.salt, iterations: fresh.iterations }, encSymKey);
    return secretKey;
  });
}

// ───────────────────────────── emergency access ─────────────────────────────

/** A short code for a public key, which two people can read to each other. */
export async function keyCode(publicKey: PublicKeyJwk): Promise<string> {
  // the same fingerprint people see on profiles and in sharing dialogs (packages/core/src/key-trust.ts)
  return publicKeyFingerprint(publicKey);
}

const keyHash = async (publicKey: PublicKeyJwk) => Array.from(await sha256(canonicalKey(publicKey)), (b) => b.toString(16).padStart(2, "0")).join("");

/** My own key code. Unlocking already checked that the public key the server holds for me matches my private key. */
export const myKeyCode = () => keyCode(unlocked().keys.publicKeyJwk);

export const listEmergency = () => guard(() => call<EmergencyList>("GET", "/api/me/emergency"));
export const inviteContact = (email: string, access: string, waitHours: number) => guard(() => call<EmergencyGrantInfo>("POST", "/api/me/emergency", { email, access, waitHours }));
export const removeGrant = (id: string) => guard(() => call<void>("DELETE", `/api/me/emergency/${id}`));
export const grantAction = (id: string, action: "accept" | "request" | "withdraw" | "reject") => guard(() => call<EmergencyGrantInfo>("POST", `/api/me/emergency/${id}`, { action }));

/** The password proof the server asks for before the account key can be handed to anyone. SSO accounts have none. */
const proofFor = async (password: string) => (unlocked().me.authMethod === "sso" ? undefined : (await proveIdentity(password)).proof);

/** Wraps my account key to the contact's public key, after I checked their code with them. */
export function confirmContact(g: EmergencyGrantInfo, password: string) {
  return guard(async () => {
    const { keys } = unlocked();
    if (!g.publicKey) throw new FriendlyError(t("They haven't accepted yet."));
    const proof = await proofFor(password);
    // asks first when this contact's key isn't the one this browser remembers
    const who = { userId: unlocked().me.id, keys };
    const subject = `contact:${g.person.email}`;
    const publicKey = await trustedPublicKey(who, subject, g.person.name ?? g.person.email, g.publicKey);
    const encKey = await wrapVaultKey(keys.symKey, publicKey);
    const info = await call<EmergencyGrantInfo>("POST", `/api/me/emergency/${g.id}`, { action: "confirm", proof, encKey, contactKey: await keyHash(g.publicKey) });
    // the person compared their code before this
    await keyTrust(who).set(subject, g.publicKey, true);
    return info;
  });
}

export const approveRequest = (id: string, password: string) => guard(async () => call<EmergencyGrantInfo>("POST", `/api/me/emergency/${id}`, { action: "approve", proof: await proofFor(password) }));

export interface OpenedEmergency {
  id: string;
  data: EmergencyData;
  vaults: { id: string; attrs: VaultAttrs; key: CryptoKey }[];
  items: Item[];
  /** the grantor's account key: kept in memory only, for a take-over */
  symRaw: Uint8Array<ArrayBuffer>;
}

/** Asks for the released key and decrypts the grantor's vaults on this device. */
export function openEmergency(id: string): Promise<OpenedEmergency> {
  return guard(async () => {
    const { keys } = unlocked();
    const data = await call<EmergencyData>("POST", `/api/me/emergency/${id}`, { action: "access" });
    let symRaw: Uint8Array<ArrayBuffer>;
    let theirs: UnlockedKeyset;
    try {
      symRaw = await exportAesKey(await unwrapVaultKey(data.encKey, keys.privateKey));
      theirs = await unlockKeysetWithSymKey(symRaw, data.keyset);
    } catch {
      throw new FriendlyError(t("The key can't be opened with your keys. Ask to be set up as their contact again."));
    }
    const ring = new KeyRing(theirs);
    const vaults: OpenedEmergency["vaults"] = [];
    for (const v of data.vaults) {
      const key = await ring.vaultKey({ id: v.id, encVaultKey: v.encVaultKey });
      vaults.push({ id: v.id, key, attrs: await decryptJSON<VaultAttrs>(key, v.encAttrs, vaultAad(v.id)) });
    }
    const items: Item[] = [];
    for (const r of data.items) {
      const vault = vaults.find((v) => v.id === r.vaultId);
      if (vault) items.push(await decryptItem(vault.key, { ...r, deleted: false } as ItemRecord));
    }
    return { id, data, vaults, items, symRaw };
  });
}

export function downloadEmergencyFile(o: OpenedEmergency, vaultId: string, ref: FileRef): Promise<Uint8Array<ArrayBuffer>> {
  return guard(async () => {
    const res = await fetch(`/api/me/emergency/${o.id}/files/${ref.fileId}`, { credentials: "same-origin", cache: "no-store" });
    if (!res.ok) throw new FriendlyError(t("The attachment couldn't be downloaded."));
    return decryptFile(o.vaults.find((v) => v.id === vaultId)!.key, new Uint8Array(await res.arrayBuffer()), ref);
  });
}

/** Sets a new password and Secret Key on the grantor's account. Returns the Secret Key for their new Emergency Kit. */
export function takeOver(o: OpenedEmergency, password: string): Promise<string> {
  return guard(async () => {
    const secretKey = generateSecretKey();
    const fresh = await passwordMaterial(o.data.grantor.email, password, secretKey);
    const encSymKey = await encryptBytes(fresh.encKey, o.symRaw, "OPW-SYM-KEY");
    await call<void>("POST", `/api/me/emergency/${o.id}`, { action: "takeover", salt: fresh.salt, iterations: fresh.iterations, verifier: fresh.verifier, encSymKey });
    return secretKey;
  });
}

export const rejectByLink = (id: string, token: string) => guard(() => call<void>("POST", "/api/auth/emergency-reject", { id, token }));

// ───────────────────────────── starting over ─────────────────────────────

const reset = <T>(action: string, body: Record<string, unknown>) => guard(() => call<T>("POST", "/api/auth/reset", { action, ...body }));
export const resetStart = (email: string) => reset<{ resetId: string }>("start", { email });
export const resetVerify = (resetId: string, code: string) => reset<ResetStatus>("verify", { resetId, code });
export const resetStatus = (resetId: string, token: string) => reset<ResetStatus>("status", { resetId, token });
export const resetConfirm = (resetId: string, token: string, phrase: string) => reset<ResetStatus>("confirm", { resetId, token, phrase });
export const resetCancel = (resetId: string, token: string) => reset<void>("cancel", { resetId, token });

/** After the wait: new keys, a new empty Personal vault, and this device signed in. */
export function resetComplete(status: ResetStatus, password: string, secretKey: string, phrase: string): Promise<void> {
  return guard(async () => {
    const email = status.plan.email;
    if (password.length < DEFAULT_POLICIES.minPasswordLength) throw new FriendlyError(t("Use at least {minPasswordLength} characters.", { minPasswordLength: DEFAULT_POLICIES.minPasswordLength }));
    const m = await createAccountMaterial(email, password, secretKey);
    const vault = await newVaultRecord(DEFAULT_VAULT_ATTRS, "personal", m.keys.publicKey);
    const session = await reset<SessionInfo>("complete", {
      resetId: status.resetId,
      token: status.token,
      phrase,
      salt: m.salt,
      iterations: m.iterations,
      verifier: m.verifier,
      keyset: m.keyset,
      vault: vault.record,
      deviceName: deviceName(),
    });
    await enterSignedIn(session, email, secretKey, m.keys, { salt: m.salt, iterations: m.iterations });
  });
}

export const knownSecretKey = () => activeKnown()?.secretKey || null;
