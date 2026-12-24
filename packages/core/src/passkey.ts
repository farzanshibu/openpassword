/**
 * Passkeys: a WebAuthn Level 3 authenticator for ES256 (P-256) and post-quantum ML-DSA credentials, platform-neutral.
 *
 * The browser extension uses it to create credentials ("none" attestation) and to sign assertions; the
 * credential is stored in the vault as a `passkey` field (see `PasskeyData`). Synced credentials set the
 * backup flags (BE + BS) and keep signCount at 0, like other synced passkey providers.
 *
 * AAGUID of the OpenPassword authenticator: d62b2362-3db1-4b38-808e-359440af1f5e
 * (16 random bytes formatted as a version-4 UUID; fixed so relying parties can recognise the provider).
 */
import { randomBytes, sha256 } from "./crypto.ts";
import { concatBytes, fromB64, toB64Url, utf8 } from "./encoding.ts";
import { isAkpJwk, mlDsaByCose, mlDsaCose, mlDsaGenerate, mlDsaSign, mlDsaSpki, type AkpJwk } from "./mldsa.ts";
import type { PasskeyData } from "./types.ts";

export const PASSKEY_AAGUID = "d62b2362-3db1-4b38-808e-359440af1f5e";
export const COSE_ALG_ES256 = -7;
/** Transports reported for OpenPassword passkeys (usable on this device and from a phone/other device). */
export const PASSKEY_TRANSPORTS = ["hybrid", "internal"];

/** authenticatorData flag bits (WebAuthn §6.1). */
export const AUTH_FLAGS = {
  UP: 0x01, // user present
  UV: 0x04, // user verified
  BE: 0x08, // backup eligible (synced credential)
  BS: 0x10, // backed up
  AT: 0x40, // attested credential data included
  ED: 0x80, // extension data included
} as const;

const subtle = () => {
  const s = globalThis.crypto?.subtle;
  if (!s) throw new Error("WebCrypto (crypto.subtle) is not available in this environment");
  return s;
};

const hexBytes = (hex: string) => new Uint8Array((hex.match(/../g) ?? []).map((h) => parseInt(h, 16)));

export function aaguidBytes(): Uint8Array<ArrayBuffer> {
  return hexBytes(PASSKEY_AAGUID.replace(/-/g, ""));
}

// ───────────────────────────── CBOR (RFC 8949), encoder only ─────────────────────────────

export type CborValue =
  | number
  | string
  | boolean
  | null
  | Uint8Array
  | CborValue[]
  | Map<CborValue, CborValue>
  | { [key: string]: CborValue };

function cborHead(major: number, arg: number): Uint8Array<ArrayBuffer> {
  const m = major << 5;
  if (arg < 24) return new Uint8Array([m | arg]);
  if (arg < 0x100) return new Uint8Array([m | 24, arg]);
  if (arg < 0x10000) return new Uint8Array([m | 25, arg >> 8, arg & 0xff]);
  if (arg < 0x100000000) return new Uint8Array([m | 26, arg >>> 24, (arg >> 16) & 0xff, (arg >> 8) & 0xff, arg & 0xff]);
  if (!Number.isSafeInteger(arg)) throw new Error("CBOR: integer out of range");
  const hi = Math.floor(arg / 0x100000000);
  const lo = arg >>> 0;
  return new Uint8Array([m | 27, hi >>> 24, (hi >> 16) & 0xff, (hi >> 8) & 0xff, hi & 0xff, lo >>> 24, (lo >> 16) & 0xff, (lo >> 8) & 0xff, lo & 0xff]);
}

/** Byte-wise comparison used for CTAP2 canonical map ordering (shorter keys first, then lexicographic). */
function compareKeys(a: Uint8Array, b: Uint8Array): number {
  if (a.length !== b.length) return a.length - b.length;
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return a[i] - b[i];
  return 0;
}

/**
 * Minimal deterministic CBOR encoder: unsigned/negative integers, byte and text strings, arrays,
 * maps (plain objects for text keys, `Map` for any keys), booleans and null. Map keys are sorted in
 * CTAP2 canonical order. Floats are not supported (WebAuthn structures never need them).
 */
export function cborEncode(v: CborValue): Uint8Array<ArrayBuffer> {
  if (v === null) return new Uint8Array([0xf6]);
  if (v === true) return new Uint8Array([0xf5]);
  if (v === false) return new Uint8Array([0xf4]);
  if (typeof v === "number") {
    if (!Number.isInteger(v)) throw new Error("CBOR: only integers are supported");
    return v >= 0 ? cborHead(0, v) : cborHead(1, -1 - v);
  }
  if (typeof v === "string") {
    const b = utf8(v);
    return concatBytes(cborHead(3, b.length), b);
  }
  if (v instanceof Uint8Array) return concatBytes(cborHead(2, v.length), v);
  if (Array.isArray(v)) return concatBytes(cborHead(4, v.length), ...v.map(cborEncode));
  const entries: [CborValue, CborValue][] = v instanceof Map ? [...v.entries()] : Object.entries(v);
  const encoded = entries.map(([k, val]) => [cborEncode(k), cborEncode(val)] as const);
  encoded.sort((a, b) => compareKeys(a[0], b[0]));
  return concatBytes(cborHead(5, encoded.length), ...encoded.flatMap(([k, val]) => [k, val]));
}

// ───────────────────────────── keys & signatures ─────────────────────────────

/** COSE_Key for an EC2 P-256 public key with alg ES256 (RFC 9052/9053). */
export function coseEc2PublicKey(x: Uint8Array, y: Uint8Array): Uint8Array<ArrayBuffer> {
  return cborEncode(
    new Map<CborValue, CborValue>([
      [1, 2], // kty: EC2
      [3, COSE_ALG_ES256], // alg: ES256
      [-1, 1], // crv: P-256
      [-2, x],
      [-3, y],
    ]),
  );
}

/** COSE_Key for an ML-DSA public key (kty AKP) */
export const coseMlDsaPublicKey = (jwk: AkpJwk): Uint8Array<ArrayBuffer> =>
  cborEncode(new Map<CborValue, CborValue>([[1, 7], [3, mlDsaCose(jwk.alg)], [-1, fromB64(jwk.pub)]]));

/** The first algorithm a site asks for that OpenPassword can make a passkey with; null for none. No list means ES256. */
export function pickPasskeyAlgorithm(params: { type: string; alg: number }[] | undefined): number | null {
  if (!params?.length) return COSE_ALG_ES256;
  return params.find((p) => p.type === "public-key" && (p.alg === COSE_ALG_ES256 || mlDsaByCose(p.alg)))?.alg ?? null;
}

function derLength(n: number): Uint8Array<ArrayBuffer> {
  if (n < 0x80) return new Uint8Array([n]);
  if (n < 0x100) return new Uint8Array([0x81, n]);
  return new Uint8Array([0x82, n >> 8, n & 0xff]);
}

function derInteger(bytes: Uint8Array): Uint8Array<ArrayBuffer> {
  let i = 0;
  while (i < bytes.length - 1 && bytes[i] === 0) i++;
  let v: Uint8Array = bytes.subarray(i);
  if (v[0] & 0x80) v = concatBytes(new Uint8Array([0]), v);
  return concatBytes(new Uint8Array([0x02]), derLength(v.length), v);
}

/** WebCrypto returns ECDSA signatures as raw r‖s; WebAuthn wants an ASN.1 DER `Ecdsa-Sig-Value`. */
export function ecdsaRawToDer(raw: Uint8Array): Uint8Array<ArrayBuffer> {
  if (raw.length === 0 || raw.length % 2) throw new Error("ECDSA signature must be r‖s of equal length");
  const n = raw.length / 2;
  const body = concatBytes(derInteger(raw.subarray(0, n)), derInteger(raw.subarray(n)));
  return concatBytes(new Uint8Array([0x30]), derLength(body.length), body);
}

/** Inverse of ecdsaRawToDer (for verifying assertions with WebCrypto). `size` = coordinate length in bytes. */
export function ecdsaDerToRaw(der: Uint8Array, size = 32): Uint8Array<ArrayBuffer> {
  let p = 0;
  const readLen = () => {
    const b = der[p++];
    if (b < 0x80) return b;
    const count = b & 0x7f;
    let n = 0;
    for (let i = 0; i < count; i++) n = (n << 8) | der[p++];
    return n;
  };
  if (der[p++] !== 0x30) throw new Error("DER: expected SEQUENCE");
  const seqLen = readLen();
  if (p + seqLen !== der.length) throw new Error("DER: bad SEQUENCE length");
  const out = new Uint8Array(size * 2);
  for (let k = 0; k < 2; k++) {
    if (der[p++] !== 0x02) throw new Error("DER: expected INTEGER");
    const len = readLen();
    let int = der.subarray(p, p + len);
    p += len;
    while (int.length > size && int[0] === 0) int = int.subarray(1);
    if (int.length > size) throw new Error("DER: integer too large");
    out.set(int, k * size + (size - int.length));
  }
  return out;
}

// ───────────────────────────── authenticator data & client data ─────────────────────────────

export const rpIdHash = (rpId: string) => sha256(rpId);

/** authenticatorData = rpIdHash(32) ‖ flags(1) ‖ signCount(4, big-endian) ‖ attestedCredentialData? */
export function buildAuthenticatorData(
  rpIdHashBytes: Uint8Array,
  flags: number,
  signCount: number,
  attestedCredentialData?: Uint8Array,
): Uint8Array<ArrayBuffer> {
  const head = new Uint8Array(37);
  head.set(rpIdHashBytes, 0);
  head[32] = flags & 0xff;
  new DataView(head.buffer).setUint32(33, signCount >>> 0);
  return attestedCredentialData ? concatBytes(head, attestedCredentialData) : head;
}

/** attestedCredentialData = aaguid(16) ‖ credentialIdLength(2) ‖ credentialId ‖ credentialPublicKey (COSE) */
export function buildAttestedCredentialData(credentialId: Uint8Array, cosePublicKey: Uint8Array): Uint8Array<ArrayBuffer> {
  const len = new Uint8Array([credentialId.length >> 8, credentialId.length & 0xff]);
  return concatBytes(aaguidBytes(), len, credentialId, cosePublicKey);
}

/** CollectedClientData serialised in the order WebAuthn §5.8.1.1 prescribes. */
export function buildClientDataJSON(
  type: "webauthn.create" | "webauthn.get",
  challenge: string,
  origin: string,
  crossOrigin = false,
  topOrigin?: string,
): Uint8Array<ArrayBuffer> {
  const data: Record<string, unknown> = { type, challenge: toB64Url(fromB64(challenge)), origin, crossOrigin };
  if (crossOrigin && topOrigin) data.topOrigin = topOrigin;
  return utf8(JSON.stringify(data));
}

// ───────────────────────────── relying party checks ─────────────────────────────

/**
 * Suffixes under which unrelated parties register names. Not the full Public Suffix List, but enough to
 * refuse the common cases where a site could claim an RP ID shared with other sites.
 */
const PUBLIC_SUFFIXES = new Set(
  (
    "co.uk org.uk ac.uk gov.uk ltd.uk plc.uk me.uk net.uk sch.uk nhs.uk com.au net.au org.au edu.au gov.au asn.au id.au " +
    "co.nz org.nz net.nz govt.nz co.jp ne.jp or.jp ac.jp go.jp ad.jp ed.jp co.kr or.kr ne.kr go.kr com.br net.br org.br gov.br " +
    "com.cn net.cn org.cn gov.cn edu.cn com.tw org.tw com.hk org.hk com.sg edu.sg com.my co.in net.in org.in firm.in gen.in ind.in " +
    "co.za org.za gov.za com.mx org.mx com.ar com.tr com.ua co.il org.il com.pl co.id or.id web.id com.ph com.vn com.pk com.ng " +
    "com.eg com.sa co.th in.th com.co com.pe com.ve com.ec com.uy com.do com.gt co.ke co.tz co.ug com.bd com.np com.lk " +
    "github.io gitlab.io vercel.app now.sh netlify.app herokuapp.com pages.dev workers.dev web.app firebaseapp.com appspot.com " +
    "blogspot.com azurewebsites.net azurestaticapps.net cloudfront.net amazonaws.com s3.amazonaws.com elasticbeanstalk.com " +
    "onrender.com fly.dev glitch.me repl.co replit.dev ngrok.io ngrok-free.app ngrok.app trycloudflare.com surge.sh " +
    "neocities.org myshopify.com deno.dev r2.dev translate.goog codeberg.page bitbucket.io readthedocs.io"
  ).split(/\s+/),
);

const isIp = (h: string) => /^\d{1,3}(\.\d{1,3}){3}$/.test(h) || h.includes(":");
export const isLocalhost = (h: string) => h === "localhost" || h.endsWith(".localhost");

/** Whether a host is a public suffix (TLD or a known shared suffix), so it can't be an RP ID by itself. */
export function isPublicSuffix(host: string): boolean {
  const h = host.toLowerCase().replace(/\.$/, "");
  return !h.includes(".") ? h !== "localhost" : PUBLIC_SUFFIXES.has(h);
}

/** WebAuthn origins: https, or http on localhost (a secure context). */
export function isPasskeyOrigin(origin: string): boolean {
  try {
    const u = new URL(origin);
    return u.protocol === "https:" || (u.protocol === "http:" && isLocalhost(u.hostname));
  } catch {
    return false;
  }
}

/**
 * The RP ID must equal the origin's host or be a registrable domain suffix of it (and not a public suffix),
 * e.g. "example.com" is valid on https://login.example.com but "com" or "github.io" are not.
 */
export function isRpIdValidForOrigin(rpId: string, origin: string): boolean {
  if (!isPasskeyOrigin(origin)) return false;
  const host = new URL(origin).hostname.toLowerCase();
  const rp = rpId.toLowerCase();
  if (!rp || isIp(rp) || rp.startsWith(".") || rp.endsWith(".")) return false;
  if (host === rp) return true;
  return host.endsWith("." + rp) && !isPublicSuffix(rp);
}

// ───────────────────────────── create & assert ─────────────────────────────

export interface CreatePasskeyOptions {
  rp: { id: string; name?: string };
  /** user.id is the relying party's user handle, base64url */
  user: { id: string; name: string; displayName?: string };
  /** base64url */
  challenge: string;
  origin: string;
  /** COSE algorithm (pickPasskeyAlgorithm); default ES256 */
  alg?: number;
  crossOrigin?: boolean;
  topOrigin?: string;
  /** vault unlock counts as user verification; default true */
  userVerified?: boolean;
  /** the site asked for the PRF extension: give the passkey its secrets (`hmac`), and answer `eval` when it's there */
  prf?: { eval?: PrfValues };
  now?: number;
}

export interface CreatedPasskey {
  /** what to store in the vault */
  passkey: PasskeyData;
  rawId: Uint8Array<ArrayBuffer>;
  clientDataJSON: Uint8Array<ArrayBuffer>;
  attestationObject: Uint8Array<ArrayBuffer>;
  authenticatorData: Uint8Array<ArrayBuffer>;
  /** SubjectPublicKeyInfo DER, as returned by AuthenticatorAttestationResponse.getPublicKey() */
  publicKeySpki: Uint8Array<ArrayBuffer>;
  publicKeyAlgorithm: number;
  transports: string[];
  /** what to put in the client extension results as `prf`; only when the site asked for it. Secret: for the site only */
  prf?: { enabled: true; results?: PrfValues };
}

export interface PasskeyAssertion {
  rawId: Uint8Array<ArrayBuffer>;
  clientDataJSON: Uint8Array<ArrayBuffer>;
  authenticatorData: Uint8Array<ArrayBuffer>;
  /** DER-encoded ECDSA (or raw ML-DSA) signature over authenticatorData ‖ SHA-256(clientDataJSON) */
  signature: Uint8Array<ArrayBuffer>;
  userHandle: Uint8Array<ArrayBuffer>;
}

const EC = { name: "ECDSA", namedCurve: "P-256" } as const;

// ───────────────────────────── PRF extension (WebAuthn L3 §10.1.4) ─────────────────────────────
// Like other platform authenticators, OpenPassword evaluates it itself and reports it in the client extension results
// only: the authenticator data carries no hmac-secret output (that is the CTAP wire format of a separate security key).

/** the site's inputs (any bytes), or the 32-byte outputs; base64url */
export interface PrfValues {
  first: string;
  second?: string;
}

/** HMAC-SHA-256(secret, SHA-256("WebAuthn PRF" ‖ 0x00 ‖ input)) for each input; null for a passkey without PRF. */
export async function passkeyPrf(passkey: Pick<PasskeyData, "hmac">, inputs: PrfValues, userVerified = true): Promise<PrfValues | null> {
  const secret = passkey.hmac?.[userVerified ? "uv" : "noUv"];
  if (!secret) return null;
  const key = await subtle().importKey("raw", fromB64(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const one = async (input: string) => {
    const salt = await sha256(concatBytes(utf8("WebAuthn PRF"), new Uint8Array(1), fromB64(input)));
    return toB64Url(new Uint8Array(await subtle().sign("HMAC", key, salt)));
  };
  return { first: await one(inputs.first), ...(inputs.second !== undefined ? { second: await one(inputs.second) } : {}) };
}

/** Which inputs apply to the chosen passkey: its own entry in `evalByCredential`, else `eval`. */
export function prfInputsFor(prf: { eval?: PrfValues; evalByCredential?: Record<string, PrfValues> }, credentialId: string): PrfValues | null {
  const own = Object.entries(prf.evalByCredential ?? {}).find(([id]) => sameB64(id, credentialId));
  return own?.[1] ?? prf.eval ?? null;
}

const sameB64 = (a: string, b: string) => a === b || toB64Url(fromB64(a)) === toB64Url(fromB64(b));

/** Creates a new credential with "none" attestation (WebAuthn §6.3.2 authenticatorMakeCredential). */
export async function createPasskey(o: CreatePasskeyOptions): Promise<CreatedPasskey> {
  const pq = mlDsaByCose(o.alg ?? COSE_ALG_ES256);
  if (!pq && o.alg !== undefined && o.alg !== COSE_ALG_ES256) throw new Error("Unsupported passkey algorithm");
  let cose: Uint8Array<ArrayBuffer>;
  let publicKeySpki: Uint8Array<ArrayBuffer>;
  let privateKeyJwk: JsonWebKey;
  if (pq) {
    const akp = mlDsaGenerate(pq);
    cose = coseMlDsaPublicKey(akp);
    publicKeySpki = mlDsaSpki(akp);
    privateKeyJwk = akp as unknown as JsonWebKey;
  } else {
    const pair = (await subtle().generateKey(EC, true, ["sign", "verify"])) as CryptoKeyPair;
    const jwk = await subtle().exportKey("jwk", pair.privateKey);
    if (!jwk.x || !jwk.y || !jwk.d) throw new Error("Could not export the passkey key");
    cose = coseEc2PublicKey(fromB64(jwk.x), fromB64(jwk.y));
    publicKeySpki = new Uint8Array(await subtle().exportKey("spki", pair.publicKey));
    privateKeyJwk = { kty: "EC", crv: "P-256", x: jwk.x, y: jwk.y, d: jwk.d };
  }
  const rawId = randomBytes(16);
  const uv = o.userVerified ?? true;
  const flags = AUTH_FLAGS.UP | (uv ? AUTH_FLAGS.UV : 0) | AUTH_FLAGS.BE | AUTH_FLAGS.BS | AUTH_FLAGS.AT;
  const authenticatorData = buildAuthenticatorData(await rpIdHash(o.rp.id), flags, 0, buildAttestedCredentialData(rawId, cose));
  const attestationObject = cborEncode({ fmt: "none", attStmt: {}, authData: authenticatorData });
  const clientDataJSON = buildClientDataJSON("webauthn.create", o.challenge, o.origin, o.crossOrigin, o.topOrigin);
  const passkey: PasskeyData = {
    credentialId: toB64Url(rawId),
    rpId: o.rp.id,
    rpName: o.rp.name || o.rp.id,
    userHandle: toB64Url(fromB64(o.user.id)),
    userName: o.user.name,
    userDisplayName: o.user.displayName ?? "",
    privateKeyJwk,
    publicKeyCose: toB64Url(cose),
    signCount: 0,
    createdAt: o.now ?? Date.now(),
    ...(o.prf ? { hmac: { uv: toB64Url(randomBytes(32)), noUv: toB64Url(randomBytes(32)) } } : {}),
  };
  const results = o.prf?.eval ? await passkeyPrf(passkey, o.prf.eval, uv) : null;
  return {
    passkey,
    rawId,
    clientDataJSON,
    attestationObject,
    authenticatorData,
    publicKeySpki,
    publicKeyAlgorithm: pq ? mlDsaCose(pq) : COSE_ALG_ES256,
    transports: [...PASSKEY_TRANSPORTS],
    ...(o.prf ? { prf: { enabled: true as const, ...(results ? { results } : {}) } } : {}),
  };
}

export interface AssertPasskeyOptions {
  /** base64url */
  challenge: string;
  origin: string;
  crossOrigin?: boolean;
  topOrigin?: string;
  userVerified?: boolean;
}

/** Signs an assertion with a stored passkey (WebAuthn §6.3.3 authenticatorGetAssertion). */
export async function assertPasskey(passkey: PasskeyData, o: AssertPasskeyOptions): Promise<PasskeyAssertion> {
  const uv = o.userVerified ?? true;
  const flags = AUTH_FLAGS.UP | (uv ? AUTH_FLAGS.UV : 0) | AUTH_FLAGS.BE | AUTH_FLAGS.BS;
  const authenticatorData = buildAuthenticatorData(await rpIdHash(passkey.rpId), flags, passkey.signCount);
  const clientDataJSON = buildClientDataJSON("webauthn.get", o.challenge, o.origin, o.crossOrigin, o.topOrigin);
  const signed = concatBytes(authenticatorData, await sha256(clientDataJSON));
  let signature: Uint8Array<ArrayBuffer>;
  const jwk: unknown = passkey.privateKeyJwk;
  if (isAkpJwk(jwk)) signature = mlDsaSign(jwk, signed);
  else {
    const { kty, crv, x, y, d } = passkey.privateKeyJwk;
    const key = await subtle().importKey("jwk", { kty, crv, x, y, d }, EC, false, ["sign"]);
    signature = ecdsaRawToDer(new Uint8Array(await subtle().sign({ name: "ECDSA", hash: "SHA-256" }, key, signed)));
  }
  return {
    rawId: fromB64(passkey.credentialId),
    clientDataJSON,
    authenticatorData,
    signature,
    userHandle: fromB64(passkey.userHandle),
  };
}

/** SubjectPublicKeyInfo (DER) for a stored passkey, e.g. to show or export the public key. */
export async function passkeyPublicKeySpki(passkey: PasskeyData): Promise<Uint8Array<ArrayBuffer>> {
  const jwk: unknown = passkey.privateKeyJwk;
  if (isAkpJwk(jwk)) return mlDsaSpki(jwk);
  const { kty, crv, x, y } = passkey.privateKeyJwk;
  const key = await subtle().importKey("jwk", { kty, crv, x, y }, EC, true, ["verify"]);
  return new Uint8Array(await subtle().exportKey("spki", key));
}
