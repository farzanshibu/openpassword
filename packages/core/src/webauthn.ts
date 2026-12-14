/**
 * Relying-party side of WebAuthn (security keys and platform authenticators as a second factor), WebCrypto only.
 *
 * Verifies registration (attestation "none": we don't make trust decisions about authenticator models) and
 * authentication responses per WebAuthn Level 3 §7.1/§7.2: the client data type, challenge, origin and
 * cross-origin flag; the RP ID hash; user presence (and user verification when asked for); the credential's
 * signature over authenticatorData ‖ SHA-256(clientDataJSON); and the signature counter (a counter that doesn't
 * increase, when either value is non-zero, signals a cloned authenticator).
 *
 * Supported credential algorithms: ES256 (-7), EdDSA/Ed25519 (-8) and RS256 (-257).
 */
import { sha256 } from "./crypto.ts";
import { concatBytes, fromB64, fromUtf8, toB64Url } from "./encoding.ts";
import { AUTH_FLAGS, COSE_ALG_ES256, ecdsaDerToRaw } from "./passkey.ts";

const subtle = () => {
  const s = globalThis.crypto?.subtle;
  if (!s) throw new Error("WebCrypto (crypto.subtle) is not available in this environment");
  return s;
};

export const COSE_ALG_EDDSA = -8;
export const COSE_ALG_RS256 = -257;
export const WEBAUTHN_ALGORITHMS = [COSE_ALG_ES256, COSE_ALG_EDDSA, COSE_ALG_RS256];

/** The response didn't verify. `code` says which check failed (for logs; show people a generic message). */
export class WebAuthnError extends Error {
  code: string;
  constructor(code: string, message: string) {
    super(message);
    this.code = code;
  }
}
const fail = (code: string, message: string): never => {
  throw new WebAuthnError(code, message);
};

// ───────────────────────────── CBOR decoder (RFC 8949, the subset WebAuthn uses) ─────────────────────────────

export type CborDecoded = number | string | boolean | null | undefined | Uint8Array | CborDecoded[] | Map<CborDecoded, CborDecoded>;

/**
 * Decodes one CBOR item and returns it with the number of bytes it used. Definite lengths only, no tags or floats,
 * integers up to 2^53, nesting up to 16 levels — anything else throws.
 */
export function cborDecodeFirst(bytes: Uint8Array): { value: CborDecoded; length: number } {
  let p = 0;
  const need = (n: number) => {
    if (n < 0 || p + n > bytes.length) fail("cbor", "Truncated CBOR");
  };
  const arg = (info: number): number => {
    if (info < 24) return info;
    const n = info === 24 ? 1 : info === 25 ? 2 : info === 26 ? 4 : info === 27 ? 8 : -1;
    if (n < 0) fail("cbor", "Unsupported CBOR length");
    need(n);
    let v = 0;
    for (let i = 0; i < n; i++) v = v * 256 + bytes[p++];
    if (!Number.isSafeInteger(v)) fail("cbor", "CBOR integer too large");
    return v;
  };
  const item = (depth: number): CborDecoded => {
    if (depth > 16) fail("cbor", "CBOR nested too deeply");
    need(1);
    const b = bytes[p++];
    const major = b >> 5;
    const info = b & 0x1f;
    if (major === 7) {
      if (info === 20) return false;
      if (info === 21) return true;
      if (info === 22) return null;
      if (info === 23) return undefined;
      return fail("cbor", "Unsupported CBOR simple value");
    }
    const a = arg(info);
    switch (major) {
      case 0:
        return a;
      case 1:
        return -1 - a;
      case 2:
        need(a);
        return bytes.slice(p, (p += a));
      case 3:
        need(a);
        return fromUtf8(bytes.slice(p, (p += a)));
      case 4: {
        if (a > bytes.length - p) fail("cbor", "Truncated CBOR");
        const out: CborDecoded[] = [];
        for (let i = 0; i < a; i++) out.push(item(depth + 1));
        return out;
      }
      case 5: {
        if (a > bytes.length - p) fail("cbor", "Truncated CBOR");
        const m = new Map<CborDecoded, CborDecoded>();
        for (let i = 0; i < a; i++) {
          const k = item(depth + 1);
          if (typeof k !== "number" && typeof k !== "string") fail("cbor", "Unsupported CBOR map key");
          if (m.has(k)) fail("cbor", "Duplicate CBOR map key");
          m.set(k, item(depth + 1));
        }
        return m;
      }
      default:
        return fail("cbor", "Unsupported CBOR type");
    }
  };
  const value = item(0);
  return { value, length: p };
}

export function cborDecode(bytes: Uint8Array): CborDecoded {
  const r = cborDecodeFirst(bytes);
  if (r.length !== bytes.length) fail("cbor", "Trailing bytes after CBOR");
  return r.value;
}

// ───────────────────────────── authenticator data ─────────────────────────────

export interface ParsedAuthenticatorData {
  rpIdHash: Uint8Array;
  flags: number;
  signCount: number;
  userPresent: boolean;
  userVerified: boolean;
  backupEligible: boolean;
  backedUp: boolean;
  credential?: {
    aaguid: string;
    id: Uint8Array;
    /** the COSE_Key bytes as sent */
    publicKey: Uint8Array;
    cose: Map<CborDecoded, CborDecoded>;
  };
}

const uuid = (b: Uint8Array) => {
  const h = Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
  return `${h.slice(0, 8)}-${h.slice(8, 12)}-${h.slice(12, 16)}-${h.slice(16, 20)}-${h.slice(20)}`;
};

export function parseAuthenticatorData(data: Uint8Array): ParsedAuthenticatorData {
  if (data.length < 37) fail("auth_data", "Authenticator data is too short");
  const flags = data[32];
  const signCount = new DataView(data.buffer, data.byteOffset, data.byteLength).getUint32(33);
  const out: ParsedAuthenticatorData = {
    rpIdHash: data.slice(0, 32),
    flags,
    signCount,
    userPresent: !!(flags & AUTH_FLAGS.UP),
    userVerified: !!(flags & AUTH_FLAGS.UV),
    backupEligible: !!(flags & AUTH_FLAGS.BE),
    backedUp: !!(flags & AUTH_FLAGS.BS),
  };
  let p = 37;
  if (flags & AUTH_FLAGS.AT) {
    if (data.length < p + 18) fail("auth_data", "Attested credential data is too short");
    const aaguid = uuid(data.subarray(p, p + 16));
    const idLen = (data[p + 16] << 8) | data[p + 17];
    p += 18;
    if (idLen < 1 || idLen > 1023 || data.length < p + idLen) fail("auth_data", "Bad credential id length");
    const id = data.slice(p, p + idLen);
    p += idLen;
    const { value, length } = cborDecodeFirst(data.subarray(p));
    if (!(value instanceof Map)) fail("auth_data", "Credential public key isn't a COSE key");
    out.credential = { aaguid, id, publicKey: data.slice(p, p + length), cose: value as Map<CborDecoded, CborDecoded> };
    p += length;
  }
  if (flags & AUTH_FLAGS.ED) {
    p += cborDecodeFirst(data.subarray(p)).length;
  }
  if (p !== data.length) fail("auth_data", "Unexpected bytes in authenticator data");
  return out;
}

// ───────────────────────────── COSE keys ─────────────────────────────

export interface VerificationKey {
  alg: number;
  verify: (signature: Uint8Array, data: Uint8Array) => Promise<boolean>;
}

const bytesAt = (m: Map<CborDecoded, CborDecoded>, k: number) => {
  const v = m.get(k);
  return v instanceof Uint8Array ? v : fail("cose", "Malformed COSE key");
};

/** Imports a COSE_Key (EC2/P-256/ES256, OKP/Ed25519/EdDSA, RSA/RS256) as a signature verifier. */
export async function importCoseKey(cose: Map<CborDecoded, CborDecoded> | Uint8Array): Promise<VerificationKey> {
  const m = cose instanceof Uint8Array ? cborDecode(cose) : cose;
  if (!(m instanceof Map)) return fail("cose", "Malformed COSE key");
  const kty = m.get(1);
  const alg = m.get(3);
  const b64 = (b: Uint8Array) => toB64Url(b);
  if (kty === 2 && alg === COSE_ALG_ES256) {
    if (m.get(-1) !== 1) fail("cose", "Unsupported curve");
    const x = bytesAt(m, -2);
    const y = bytesAt(m, -3);
    if (x.length !== 32 || y.length !== 32) fail("cose", "Malformed COSE key");
    const key = await subtle().importKey("jwk", { kty: "EC", crv: "P-256", x: b64(x), y: b64(y) }, { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
    return {
      alg,
      verify: async (sig, data) => {
        let raw: Uint8Array<ArrayBuffer>;
        try {
          raw = ecdsaDerToRaw(sig);
        } catch {
          return false;
        }
        return subtle().verify({ name: "ECDSA", hash: "SHA-256" }, key, raw, data as Uint8Array<ArrayBuffer>);
      },
    };
  }
  if (kty === 1 && alg === COSE_ALG_EDDSA) {
    if (m.get(-1) !== 6) fail("cose", "Unsupported curve");
    const x = bytesAt(m, -2);
    if (x.length !== 32) fail("cose", "Malformed COSE key");
    const key = await subtle().importKey("raw", x as Uint8Array<ArrayBuffer>, { name: "Ed25519" }, false, ["verify"]);
    return { alg, verify: (sig, data) => subtle().verify({ name: "Ed25519" }, key, sig as Uint8Array<ArrayBuffer>, data as Uint8Array<ArrayBuffer>) };
  }
  if (kty === 3 && alg === COSE_ALG_RS256) {
    const n = bytesAt(m, -1);
    const e = bytesAt(m, -2);
    if (n.length < 256) fail("cose", "RSA key too short");
    const key = await subtle().importKey("jwk", { kty: "RSA", n: b64(n), e: b64(e), alg: "RS256" }, { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["verify"]);
    return { alg, verify: (sig, data) => subtle().verify({ name: "RSASSA-PKCS1-v1_5" }, key, sig as Uint8Array<ArrayBuffer>, data as Uint8Array<ArrayBuffer>) };
  }
  return fail("unsupported_algorithm", "This security key uses an algorithm OpenPassword doesn't support");
}

// ───────────────────────────── JSON shapes (WebAuthn L3 toJSON) ─────────────────────────────

export interface RegistrationResponseJSON {
  id: string;
  rawId: string;
  type: "public-key";
  response: { clientDataJSON: string; attestationObject: string; transports?: string[] };
  authenticatorAttachment?: string | null;
  clientExtensionResults?: Record<string, unknown>;
}

export interface AuthenticationResponseJSON {
  id: string;
  rawId: string;
  type: "public-key";
  response: { clientDataJSON: string; authenticatorData: string; signature: string; userHandle?: string | null };
  authenticatorAttachment?: string | null;
  clientExtensionResults?: Record<string, unknown>;
}

export interface CreationOptionsJSON {
  challenge: string;
  rp: { id: string; name: string };
  user: { id: string; name: string; displayName: string };
  pubKeyCredParams: { type: "public-key"; alg: number }[];
  timeout: number;
  excludeCredentials: { type: "public-key"; id: string; transports?: string[] }[];
  authenticatorSelection: { residentKey: "discouraged" | "preferred" | "required"; userVerification: "discouraged" | "preferred" | "required" };
  attestation: "none";
  extensions?: PrfExtensionJSON;
}

/** The PRF extension's input, base64url (WebAuthn L3 §10.1.4). Account passkeys use it; see account-passkey.ts. */
export interface PrfExtensionJSON {
  prf?: { eval?: { first: string } };
}

export interface RequestOptionsJSON {
  challenge: string;
  rpId: string;
  timeout: number;
  allowCredentials: { type: "public-key"; id: string; transports?: string[] }[];
  userVerification: "discouraged" | "preferred" | "required";
  extensions?: PrfExtensionJSON;
}

// ───────────────────────────── verification ─────────────────────────────

interface ExpectedCommon {
  /** base64url challenge the server issued */
  challenge: string;
  /** exact origins allowed, e.g. ["https://vault.example.com"] */
  origins: string[];
  rpId: string;
  requireUserVerification?: boolean;
}

function decodeB64(s: unknown, what: string): Uint8Array<ArrayBuffer> {
  if (typeof s !== "string" || !/^[A-Za-z0-9_\-+/=]*$/.test(s)) return fail("malformed", `Malformed ${what}`);
  try {
    return fromB64(s);
  } catch {
    return fail("malformed", `Malformed ${what}`);
  }
}

const canonB64 = (s: string) => toB64Url(fromB64(s));

function checkClientData(raw: Uint8Array, type: "webauthn.create" | "webauthn.get", e: ExpectedCommon) {
  let cd: { type?: unknown; challenge?: unknown; origin?: unknown; crossOrigin?: unknown };
  try {
    cd = JSON.parse(fromUtf8(raw));
  } catch {
    return fail("client_data", "Malformed client data");
  }
  if (cd.type !== type) fail("client_data_type", "Unexpected client data type");
  if (typeof cd.challenge !== "string" || canonB64(cd.challenge) !== canonB64(e.challenge)) fail("challenge", "The challenge doesn't match");
  if (typeof cd.origin !== "string" || !e.origins.includes(cd.origin)) fail("origin", "The origin doesn't match");
  if (cd.crossOrigin === true) fail("cross_origin", "Cross-origin requests aren't allowed");
}

async function checkAuthData(ad: ParsedAuthenticatorData, e: ExpectedCommon) {
  const expected = await sha256(e.rpId);
  if (ad.rpIdHash.length !== 32 || !ad.rpIdHash.every((b, i) => b === expected[i])) fail("rp_id", "The relying party doesn't match");
  if (!ad.userPresent) fail("user_presence", "The security key didn't confirm user presence");
  if (e.requireUserVerification && !ad.userVerified) fail("user_verification", "The security key didn't verify the user");
}

export interface VerifiedRegistration {
  /** base64url credential id */
  credentialId: string;
  /** base64url COSE public key */
  publicKey: string;
  algorithm: number;
  signCount: number;
  aaguid: string;
  transports: string[];
  backupEligible: boolean;
  backedUp: boolean;
  userVerified: boolean;
  attestationFormat: string;
}

export async function verifyRegistrationResponse(r: RegistrationResponseJSON, e: ExpectedCommon & { algorithms?: number[] }): Promise<VerifiedRegistration> {
  if (!r || r.type !== "public-key" || !r.response) fail("malformed", "Malformed registration");
  const rawId = decodeB64(r.rawId, "credential id");
  if (typeof r.id !== "string" || canonB64(r.id) !== toB64Url(rawId)) fail("malformed", "Credential id mismatch");
  checkClientData(decodeB64(r.response.clientDataJSON, "client data"), "webauthn.create", e);
  const att = cborDecode(decodeB64(r.response.attestationObject, "attestation"));
  if (!(att instanceof Map)) return fail("attestation", "Malformed attestation object");
  const fmt = att.get("fmt");
  const authData = att.get("authData");
  if (typeof fmt !== "string" || !(authData instanceof Uint8Array) || !(att.get("attStmt") instanceof Map)) fail("attestation", "Malformed attestation object");
  // We ask for "none" and don't rely on attestation; a statement in another format is ignored, not trusted.
  const ad = parseAuthenticatorData(authData as Uint8Array);
  await checkAuthData(ad, e);
  if (!ad.credential) return fail("auth_data", "No credential in the registration");
  if (toB64Url(ad.credential.id) !== toB64Url(rawId)) fail("malformed", "Credential id mismatch");
  const key = await importCoseKey(ad.credential.cose);
  if (!(e.algorithms ?? WEBAUTHN_ALGORITHMS).includes(key.alg)) fail("unsupported_algorithm", "Unsupported algorithm");
  const transports = Array.isArray(r.response.transports) ? r.response.transports.filter((t) => typeof t === "string" && t.length < 32).slice(0, 8) : [];
  return {
    credentialId: toB64Url(rawId),
    publicKey: toB64Url(ad.credential.publicKey),
    algorithm: key.alg,
    signCount: ad.signCount,
    aaguid: ad.credential.aaguid,
    transports,
    backupEligible: ad.backupEligible,
    backedUp: ad.backedUp,
    userVerified: ad.userVerified,
    attestationFormat: fmt as string,
  };
}

export interface VerifiedAuthentication {
  signCount: number;
  userVerified: boolean;
  backedUp: boolean;
  /** the counter didn't increase although the authenticator keeps one: possibly a cloned authenticator */
  cloneWarning: boolean;
}

export async function verifyAuthenticationResponse(
  r: AuthenticationResponseJSON,
  e: ExpectedCommon & { credential: { id: string; publicKey: string; signCount: number } },
): Promise<VerifiedAuthentication> {
  if (!r || r.type !== "public-key" || !r.response) fail("malformed", "Malformed assertion");
  const rawId = decodeB64(r.rawId, "credential id");
  if (toB64Url(rawId) !== canonB64(e.credential.id) || typeof r.id !== "string" || canonB64(r.id) !== toB64Url(rawId)) fail("credential", "Unknown credential");
  const clientData = decodeB64(r.response.clientDataJSON, "client data");
  checkClientData(clientData, "webauthn.get", e);
  const authData = decodeB64(r.response.authenticatorData, "authenticator data");
  const ad = parseAuthenticatorData(authData);
  await checkAuthData(ad, e);
  const key = await importCoseKey(decodeB64(e.credential.publicKey, "public key"));
  const signed = concatBytes(authData, await sha256(clientData));
  if (!(await key.verify(decodeB64(r.response.signature, "signature"), signed))) fail("signature", "The signature doesn't verify");
  const cloneWarning = (ad.signCount !== 0 || e.credential.signCount !== 0) && ad.signCount <= e.credential.signCount;
  return { signCount: ad.signCount, userVerified: ad.userVerified, backedUp: ad.backedUp, cloneWarning };
}
