/**
 * Passkeys that sign in to and unlock an OpenPassword account (not the passkeys saved as items; see passkey.ts).
 *
 * The account's symmetric key is wrapped with AES-256-GCM under a key derived (HKDF-SHA256) from the authenticator's
 * WebAuthn PRF output. That output is computed by the authenticator, after it verified the user, and stays on the
 * device: the server stores only the wrapped account key and checks the WebAuthn signature, so it can authenticate the
 * person but can't open anything. An authenticator without PRF can't be used.
 */
import type { ApiClient, SecondFactor, SrpProof } from "./api.ts";
import { decryptBytes, encryptBytes, importAesKey, unlockKeysetWithSymKey, type EncBlob, type UnlockedKeyset } from "./crypto.ts";
import { fromB64, toB64Url, utf8 } from "./encoding.ts";
import type { AccountPasskeyInfo, MfaMethods, SessionInfo } from "./types.ts";
import type { AuthenticationResponseJSON, CreationOptionsJSON, RegistrationResponseJSON, RequestOptionsJSON } from "./webauthn.ts";
import { msg, t } from "./i18n/index.ts";

/**
 * The PRF input every account passkey is evaluated with. It's the same for all of them so that a sign-in can start
 * without knowing which credential will be picked (no email address); the output still differs per credential, because
 * each has its own secret in the authenticator.
 */
export const ACCOUNT_PASSKEY_PRF_INPUT = toB64Url(utf8("OpenPassword account passkey v1"));

export const PASSKEY_PRF_UNSUPPORTED = msg("This passkey can't be used to unlock OpenPassword: the authenticator (or this browser) doesn't support the PRF extension. Try another authenticator, such as a recent security key, phone or password manager that supports it.");

export class PasskeyPrfError extends Error {
  constructor(message = t(PASSKEY_PRF_UNSUPPORTED)) {
    super(message);
    this.name = "PasskeyPrfError";
  }
}

/** A WebAuthn ceremony's result, with the PRF output kept apart from what's sent to the server. */
export interface PasskeyCeremony<R> {
  credential: R;
  /** the PRF output (32 bytes), or null when the authenticator doesn't support it */
  prf: Uint8Array | null;
}

/**
 * Takes the PRF output out of a response in WebAuthn L3 JSON form. What's returned for the server carries no
 * extension results at all.
 */
export function splitPrf<R extends { clientExtensionResults?: Record<string, unknown> }>(response: R): PasskeyCeremony<R> {
  const first = (response.clientExtensionResults?.prf as { results?: { first?: unknown } } | undefined)?.results?.first;
  return {
    credential: { ...response, clientExtensionResults: {} },
    prf: typeof first === "string" && first ? fromB64(first) : null,
  };
}

const subtle = () => globalThis.crypto.subtle;

async function wrappingKey(prf: Uint8Array, userId: string, credentialId: string) {
  if (prf.length < 32) throw new PasskeyPrfError();
  const ikm = await subtle().importKey("raw", new Uint8Array(prf), "HKDF", false, ["deriveBits"]);
  const bits = await subtle().deriveBits({ name: "HKDF", hash: "SHA-256", salt: utf8(`${userId}:${credentialId}`), info: utf8("OPW-ACCOUNT-PASSKEY-V1") }, ikm, 256);
  return importAesKey(new Uint8Array(bits));
}

const aad = (userId: string, credentialId: string) => `OPW-PASSKEY-SYM-KEY:${userId}:${credentialId}`;

/** The account key, wrapped for one passkey of one person. */
export async function wrapAccountKeyForPasskey(prf: Uint8Array, symRaw: Uint8Array<ArrayBuffer>, userId: string, credentialId: string): Promise<EncBlob> {
  return encryptBytes(await wrappingKey(prf, userId, credentialId), symRaw, aad(userId, credentialId));
}

export async function unwrapAccountKeyWithPasskey(prf: Uint8Array, blob: EncBlob, userId: string, credentialId: string): Promise<Uint8Array<ArrayBuffer>> {
  return decryptBytes(await wrappingKey(prf, userId, credentialId), blob, aad(userId, credentialId));
}

/** Adds a passkey to the signed-in account. `proof` is a fresh SRP proof of the account password. */
export async function registerAccountPasskey(
  api: ApiClient,
  o: {
    proof: SrpProof;
    userId: string;
    symRaw: Uint8Array<ArrayBuffer>;
    name: string;
    create: (options: CreationOptionsJSON) => Promise<PasskeyCeremony<RegistrationResponseJSON>>;
  },
): Promise<AccountPasskeyInfo> {
  const { options } = await api.accountPasskeyOptions(o.proof);
  const { credential, prf } = await o.create(options);
  if (!prf) throw new PasskeyPrfError();
  return api.addAccountPasskey({ name: o.name, credential, encSymKey: await wrapAccountKeyForPasskey(prf, o.symRaw, o.userId, credential.id) });
}

export interface PasskeyLoginResult {
  session: SessionInfo;
  keys: UnlockedKeyset;
  email: string;
}

/** Passkey sign-in needs Duo too (the account requires it). Call `complete()` with `{ duo: duoTx }`. */
export class PasskeyMfaRequiredError extends Error {
  mfaToken: string;
  methods: MfaMethods;
  email: string;
  complete: (c: SecondFactor) => Promise<PasskeyLoginResult>;
  constructor(mfaToken: string, methods: MfaMethods, email: string, complete: PasskeyMfaRequiredError["complete"]) {
    super(t("Two-factor authentication required"));
    this.mfaToken = mfaToken;
    this.methods = methods;
    this.email = email;
    this.complete = complete;
  }
}

/**
 * Signs in and unlocks with a passkey, without email address, Secret Key or password. `expectEmail` (unlocking a
 * particular account) makes the server refuse a passkey of anyone else.
 */
export async function passkeyLogin(
  api: ApiClient,
  get: (options: RequestOptionsJSON) => Promise<PasskeyCeremony<AuthenticationResponseJSON>>,
  deviceName: string,
  expectEmail?: string,
): Promise<PasskeyLoginResult> {
  const { challengeId, options } = await api.passkeyOptions();
  const { credential, prf } = await get(options);
  if (!prf) throw new PasskeyPrfError();
  const r = await api.passkeySignIn({ challengeId, credential, deviceName, ...(expectEmail ? { email: expectEmail } : {}) });
  const finish = async (session: SessionInfo): Promise<PasskeyLoginResult> => {
    const symRaw = await unwrapAccountKeyWithPasskey(prf, r.encSymKey, session.user.id, credential.id);
    const keys = await unlockKeysetWithSymKey(symRaw, session.keyset);
    api.token = session.token;
    return { session, keys, email: r.email };
  };
  if ("mfaRequired" in r) {
    throw new PasskeyMfaRequiredError(r.mfaToken, r.methods, r.email, async (m) => finish(await api.mfaVerify({ mfaToken: r.mfaToken, ...m })));
  }
  return finish(r);
}
