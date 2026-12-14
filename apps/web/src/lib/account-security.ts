"use client";
import {
  ApiError,
  RecoveryCodeFormatError,
  ServerProofError,
  createRecoveryCode,
  deriveRecoveryCodeKeys,
  encryptBytes,
  generateSecretKey,
  openRecoveryCodeSymKey,
  parseRecoveryCode,
  passwordMaterial,
  srpClientProof,
  unlockKeyset,
  type EncBlob,
  type Keyset,
  type MfaMethods,
  type AccountPasskeyInfo,
  registerAccountPasskey,
  rawSymKey,
  PasskeyPrfError,
  type RecoveryCodeKeys,
  type RecoveryCodeStatus,
  type RequestOptionsJSON,
  type SecondFactor,
  type SecurityKeyInfo,
} from "@openpassword/core";
import { api, deviceName } from "./client";
import { DuoPending, FriendlyError, enterSignedIn, proveIdentity, refreshMe, useVault } from "./vault";
import { createCredential, createPasskey } from "./webauthn";
import { t } from "@openpassword/core";

/** Account security in Settings and on the sign-in page: recovery codes and security keys (see docs/). */

function friendly(e: unknown): never {
  if (e instanceof FriendlyError) throw e;
  if (e instanceof ServerProofError) throw new FriendlyError(e.message);
  if (e instanceof ApiError && e.code === "duo_pending") throw new DuoPending(e.message);
  if (e instanceof ApiError || e instanceof PasskeyPrfError) throw new FriendlyError(e.message);
  if (e instanceof TypeError) throw new FriendlyError(t("Can't reach the server. Check your connection and try again."));
  if (e instanceof Error && e.name === "WebAuthnUserError") throw new FriendlyError(e.message);
  console.error(e);
  throw new FriendlyError(t("Something went wrong. Try again."));
}

// ───────────────────────────── recovery code (Settings) ─────────────────────────────

export async function recoveryCodeInfo(): Promise<{ available: boolean; code: RecoveryCodeStatus | null }> {
  try {
    return await api.recoveryCode();
  } catch (e) {
    friendly(e);
  }
}

/** Creates (or replaces) the recovery code. Returns it: show it once, then it's gone from this device. */
export async function setUpRecoveryCode(password: string, delayHours: number): Promise<{ code: string; status: RecoveryCodeStatus }> {
  const keys = useVault.getState().keys;
  if (!keys) throw new FriendlyError(t("Unlock OpenPassword first."));
  try {
    const a = await proveIdentity(password);
    const { code, setup } = await createRecoveryCode(keys.symKey);
    const status = await api.setRecoveryCode({ proof: a.proof, delayHours, ...setup });
    return { code, status };
  } catch (e) {
    friendly(e);
  }
}

export async function removeRecoveryCode(password: string) {
  try {
    await api.deleteRecoveryCode((await proveIdentity(password)).proof);
  } catch (e) {
    friendly(e);
  }
}

// ───────────────────────────── recovery code (signed out) ─────────────────────────────

export type RecoveryStep =
  | { kind: "waiting"; readyAt: number }
  | { kind: "mfa"; methods: MfaMethods; securityKeyOptions: () => Promise<RequestOptionsJSON>; duoStart: () => Promise<{ url: string; duoTx: string }> }
  | { kind: "ready" };

/**
 * Recovering an account with a recovery code, step by step: `start` (email + code) → `verify` (emailed code) →
 * (`secondFactor`) → `complete` (new password; a new Secret Key is made here). The code never leaves the device: the
 * server gets an SRP proof made with a key derived from it, and releases the account key wrapped by another.
 */
export class RecoveryCodeFlow {
  email = "";
  private keys: RecoveryCodeKeys | null = null;
  private attemptId = "";
  private B = "";
  private mfaToken = "";
  private released: { token: string; encSymKey: EncBlob; keyset: Keyset } | null = null;

  async start(email: string, code: string) {
    this.email = email.trim().toLowerCase();
    let rc: Uint8Array<ArrayBuffer>;
    try {
      rc = await parseRecoveryCode(code);
    } catch (e) {
      if (e instanceof RecoveryCodeFormatError) throw new FriendlyError(e.message);
      throw e;
    }
    this.keys = await deriveRecoveryCodeKeys(rc);
    try {
      const r = await api.recoveryCodeStart({ email: this.email, codeId: this.keys.id });
      this.attemptId = r.attemptId;
      this.B = r.B;
    } catch (e) {
      friendly(e);
    }
  }

  async verify(emailCode: string): Promise<RecoveryStep> {
    if (!this.keys) throw new FriendlyError(t("Start again."));
    const p = await srpClientProof(this.keys.authKey, this.B);
    let r: Awaited<ReturnType<typeof api.recoveryCodeVerify>>;
    try {
      r = await api.recoveryCodeVerify({ attemptId: this.attemptId, emailCode: emailCode.replace(/\s/g, ""), A: p.A, M1: p.M1 });
    } catch (e) {
      if (e instanceof ApiError && e.code === "code_invalid") throw new FriendlyError(e.message);
      friendly(e);
    }
    if (r.M2 !== p.M2) throw new FriendlyError(new ServerProofError().message);
    if ("waiting" in r) return { kind: "waiting", readyAt: r.readyAt };
    if ("mfaRequired" in r) {
      this.mfaToken = r.mfaToken;
      return { kind: "mfa", methods: r.methods, securityKeyOptions: () => api.mfaWebauthnOptions(this.mfaToken), duoStart: () => api.duoStart(this.mfaToken).catch(friendly) };
    }
    this.released = { token: r.token, encSymKey: r.encSymKey, keyset: r.keyset };
    return { kind: "ready" };
  }

  async secondFactor(f: SecondFactor): Promise<RecoveryStep> {
    try {
      const r = await api.recoveryCodeMfa({ attemptId: this.attemptId, mfaToken: this.mfaToken, ...f });
      this.released = { token: r.token, encSymKey: r.encSymKey, keyset: r.keyset };
      return { kind: "ready" };
    } catch (e) {
      friendly(e);
    }
  }

  /** Sets the new password with a new Secret Key and signs this device in. Returns the new Secret Key. */
  async complete(password: string): Promise<string> {
    if (!this.keys || !this.released) throw new FriendlyError(t("Start again."));
    try {
      const symRaw = await openRecoveryCodeSymKey(this.keys, this.released.encSymKey);
      const secretKey = generateSecretKey();
      const fresh = await passwordMaterial(this.email, password, secretKey);
      const encSymKey = await encryptBytes(fresh.encKey, symRaw, "OPW-SYM-KEY");
      const session = await api.recoveryCodeComplete({
        attemptId: this.attemptId,
        token: this.released.token,
        salt: fresh.salt,
        iterations: fresh.iterations,
        verifier: fresh.verifier,
        encSymKey,
        deviceName: deviceName(),
      });
      const keys = await unlockKeyset(fresh.encKey, session.keyset);
      await enterSignedIn(session, this.email, secretKey, keys, { salt: fresh.salt, iterations: fresh.iterations });
      this.keys = null;
      this.released = null;
      return secretKey;
    } catch (e) {
      friendly(e);
    }
  }
}

// ───────────────────────────── passkeys (sign in and unlock) ─────────────────────────────

export async function listPasskeys(): Promise<AccountPasskeyInfo[]> {
  try {
    return await api.accountPasskeys();
  } catch (e) {
    friendly(e);
  }
}

/** Adds a passkey: the account password now, then the browser's passkey prompt. The account key is wrapped here. */
export async function addPasskey(name: string, password: string): Promise<AccountPasskeyInfo> {
  const { me, keys } = useVault.getState();
  if (!me || !keys) throw new FriendlyError(t("Unlock first."));
  try {
    const { proof } = await proveIdentity(password);
    return await registerAccountPasskey(api, { proof, userId: me.id, symRaw: await rawSymKey(keys), name, create: createPasskey });
  } catch (e) {
    friendly(e);
  }
}

export async function renamePasskey(id: string, name: string) {
  try {
    return await api.renameAccountPasskey(id, name);
  } catch (e) {
    friendly(e);
  }
}

export async function removePasskey(id: string) {
  try {
    await api.removeAccountPasskey(id);
  } catch (e) {
    friendly(e);
  }
}

// ───────────────────────────── security keys ─────────────────────────────

export async function listSecurityKeys(): Promise<SecurityKeyInfo[]> {
  try {
    return await api.securityKeys();
  } catch (e) {
    friendly(e);
  }
}

/** Registers a security key (the browser asks to touch it). Returns two-factor recovery codes when this turned 2FA on. */
export async function addSecurityKey(name: string, o: { refresh?: boolean } = {}): Promise<{ key: SecurityKeyInfo; recoveryCodes: string[] | null }> {
  try {
    const options = await api.securityKeyOptions();
    const credential = await createCredential(options);
    const r = await api.addSecurityKey(name, credential);
    if (o.refresh !== false) await refreshMe();
    return r;
  } catch (e) {
    friendly(e);
  }
}

export async function renameSecurityKey(id: string, name: string) {
  try {
    return await api.renameSecurityKey(id, name);
  } catch (e) {
    friendly(e);
  }
}

export async function removeSecurityKey(id: string, password: string) {
  try {
    await api.removeSecurityKey(id, (await proveIdentity(password)).proof);
    await refreshMe();
  } catch (e) {
    friendly(e);
  }
}

/** New two-factor recovery codes, confirmed with the account password (for accounts with only security keys). */
export async function newMfaRecoveryCodesWithPassword(password: string): Promise<string[]> {
  try {
    return (await api.mfaRecoveryCodes({ proof: (await proveIdentity(password)).proof })).recoveryCodes;
  } catch (e) {
    friendly(e);
  }
}
