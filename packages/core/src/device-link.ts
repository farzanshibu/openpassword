/**
 * Code-authenticated device linking for single sign-on accounts (see docs/device-linking.md).
 *
 * A new device needs the account symmetric key. A device that already has it (or an administrator, through the
 * account recovery key) sends it — but only over a channel keyed by a short code that a person carries between
 * the two screens, so the server that relays the messages can't put itself in the middle.
 *
 * The channel is CPace (draft-irtf-cfrg-cpace), a balanced PAKE, instantiated on NIST P-256:
 *
 *   sid  = SHA-256(lv("OPW-LINK-SID-v1", userId, deviceId, nonce))            nonce: 16 fresh random bytes from the approver
 *   G    = encode_to_curve(generator_string(DSI, code, CI, sid))             RFC 9380 P256_XMD:SHA-256_SSWU_NU_
 *   Ya   = x(ya·G)      Yb = x(yb·G)                                         ya, yb: fresh ECDH scalars (WebCrypto)
 *   ek                  ct, ss                  the approver's fresh ML-KEM-768 key, the new device's encapsulation
 *   K    = x(ya·Yb) = x(yb·Ya)
 *   ISK  = SHA-256(lv(DSI‖"_ISK", sid, K, ss) ‖ lv(Ya, "approver") ‖ lv(ek) ‖ lv(Yb, "device") ‖ lv(ct))
 *   Tb   = HMAC(HKDF(ISK, "OPW-LINK-CONFIRM-B"), "B" ‖ h)   new device → approver (proves it used the same code)
 *   Ta   = HMAC(HKDF(ISK, "OPW-LINK-CONFIRM-A"), "A" ‖ h)   approver → new device, only after Tb verified
 *   data = AES-256-GCM(HKDF(ISK, "OPW-LINK-ENC"), {symKey, publicKey thumbprint}, AAD "OPW-LINK-PAYLOAD:" ‖ hex(h))
 *                                                          where h = SHA-256(sid ‖ transcript)
 *
 * Someone relaying (or rewriting) the messages without the code gets one guess per round — 30 bits, so 1 in ~10⁹ —
 * and a wrong guess is detected by the side it talks to. Nothing sent is useful for guessing the code offline.
 *
 * ML-KEM is there for later: someone who records the messages and one day breaks P-256 could recover K (trying the 2^30
 * codes), but not ss, so the recorded account key stays encrypted. The approver's ML-KEM key lives in its round state
 * only. Authentication still rests on the code and P-256.
 *
 * Scalar multiplications run in WebCrypto's native ECDH (`deriveBits` with the hashed generator imported as a
 * public key), so the secret scalars never touch JavaScript BigInts. Only the code-dependent generator and the
 * square root that turns a received x-coordinate back into a point use BigInt arithmetic. Messages are x-only
 * (32 bytes): x(k·P) = x(k·(−P)), so the y sign doesn't matter. This follows CPace's construction but isn't
 * byte-compatible with the draft's test vectors (x-only encodings, our own session id and transcript labels).
 */
import { ml_kem768 } from "@noble/post-quantum/ml-kem.js";
import { SECRET_KEY_ALPHABET, encryptJSON, decryptJSON, importAesKey, randomBytes, randomInt, sha256, type EncBlob, type PublicKeyJwk } from "./crypto.ts";
import { concatBytes, fromB64, toB64, toB64Url, toHex, utf8 } from "./encoding.ts";
import { bigToBytes, bytesToBig, modPow } from "./srp.ts";
import { t } from "./i18n/index.ts";

const subtle = () => {
  const s = globalThis.crypto?.subtle;
  if (!s) throw new Error(t("WebCrypto (crypto.subtle) is not available in this environment"));
  return s;
};

// ───────────────────────────── P-256 field arithmetic (public values only) ─────────────────────────────

const P = 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffffn;
const A = P - 3n;
const B = 0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604bn;
/** SSWU's Z for P-256 (RFC 9380 §8.2) */
const Z = P - 10n;

const mod = (a: bigint) => {
  const r = a % P;
  return r < 0n ? r + P : r;
};
const pw = (b: bigint, e: bigint) => modPow(b, e, P);
/** inv0: 0 for 0 (RFC 9380 §4) */
const inv = (a: bigint) => pw(mod(a), P - 2n);
const isSquare = (a: bigint) => {
  const x = pw(mod(a), (P - 1n) / 2n);
  return x === 0n || x === 1n;
};
/** p ≡ 3 (mod 4) */
const sqrt = (a: bigint) => pw(mod(a), (P + 1n) / 4n);
const sgn0 = (a: bigint) => a & 1n;
const curveRhs = (x: bigint) => mod(x * x * x + A * x + B);

export interface AffinePoint {
  x: bigint;
  y: bigint;
}

/** expand_message_xmd with SHA-256 (RFC 9380 §5.3.1). */
export async function expandMessageXmd(msg_: Uint8Array, dst: Uint8Array, lenInBytes: number): Promise<Uint8Array<ArrayBuffer>> {
  const ell = Math.ceil(lenInBytes / 32);
  if (ell > 255 || lenInBytes > 65535 || dst.length > 255) throw new Error("expand_message_xmd: bad length");
  const dstPrime = concatBytes(dst, new Uint8Array([dst.length]));
  const msgPrime = concatBytes(new Uint8Array(64), msg_, new Uint8Array([lenInBytes >> 8, lenInBytes & 0xff, 0]), dstPrime);
  const b0 = await sha256(msgPrime);
  const out: Uint8Array[] = [];
  let prev = await sha256(concatBytes(b0, new Uint8Array([1]), dstPrime));
  out.push(prev);
  for (let i = 2; i <= ell; i++) {
    const x = new Uint8Array(32);
    for (let j = 0; j < 32; j++) x[j] = b0[j] ^ prev[j];
    prev = await sha256(concatBytes(x, new Uint8Array([i]), dstPrime));
    out.push(prev);
  }
  return concatBytes(...out).slice(0, lenInBytes);
}

/** hash_to_field for P-256 (L = 48). */
export async function hashToFieldP256(msg_: Uint8Array, dst: Uint8Array, count: number): Promise<bigint[]> {
  const bytes = await expandMessageXmd(msg_, dst, 48 * count);
  return Array.from({ length: count }, (_, i) => mod(bytesToBig(bytes.subarray(48 * i, 48 * (i + 1)))));
}

/** Simplified SWU map for P-256 (RFC 9380 §6.6.2). */
export function mapToCurveSswuP256(u: bigint): AffinePoint {
  const u2 = mod(u * u);
  const tv1 = inv(mod(Z * Z * mod(u2 * u2) + Z * u2));
  let x1 = mod(mod(-B * inv(A)) * (1n + tv1));
  if (tv1 === 0n) x1 = mod(B * inv(mod(Z * A)));
  const gx1 = curveRhs(x1);
  const x2 = mod(Z * u2 * x1);
  let x: bigint;
  let y: bigint;
  if (isSquare(gx1)) {
    x = x1;
    y = sqrt(gx1);
  } else {
    x = x2;
    y = sqrt(curveRhs(x2));
  }
  if (sgn0(u) !== sgn0(y)) y = mod(-y);
  return { x, y };
}

function addPoints(p: AffinePoint, q: AffinePoint): AffinePoint {
  let l: bigint;
  if (p.x === q.x) {
    if (mod(p.y + q.y) === 0n) throw new Error("point at infinity");
    l = mod((3n * p.x * p.x + A) * inv(2n * p.y));
  } else l = mod((q.y - p.y) * inv(q.x - p.x));
  const x = mod(l * l - p.x - q.x);
  return { x, y: mod(l * (p.x - x) - p.y) };
}

/** encode_to_curve, P256_XMD:SHA-256_SSWU_NU_ (cofactor 1). */
export async function encodeToCurveP256(msg_: Uint8Array, dst: Uint8Array): Promise<AffinePoint> {
  const [u] = await hashToFieldP256(msg_, dst, 1);
  return mapToCurveSswuP256(u);
}

/** hash_to_curve, P256_XMD:SHA-256_SSWU_RO_ (used only to check the map against RFC 9380's test vectors). */
export async function hashToCurveP256(msg_: Uint8Array, dst: Uint8Array): Promise<AffinePoint> {
  const [u0, u1] = await hashToFieldP256(msg_, dst, 2);
  return addPoints(mapToCurveSswuP256(u0), mapToCurveSswuP256(u1));
}

/** The point with this x-coordinate (either y); throws if x isn't on the curve. */
export function liftX(x: bigint): AffinePoint {
  if (x <= 0n || x >= P) throw new LinkProtocolError(t("Invalid device-link message"));
  const rhs = curveRhs(x);
  if (!isSquare(rhs)) throw new LinkProtocolError(t("Invalid device-link message"));
  const y = sqrt(rhs);
  if (mod(y * y) !== rhs) throw new LinkProtocolError(t("Invalid device-link message"));
  return { x, y };
}

const ECDH = { name: "ECDH", namedCurve: "P-256" } as const;

function importPoint(p: AffinePoint): Promise<CryptoKey> {
  const raw = concatBytes(new Uint8Array([4]), bigToBytes(p.x, 32), bigToBytes(p.y, 32));
  return subtle().importKey("raw", raw, ECDH, false, []);
}

/** x(k·P) via native ECDH; throws for the point at infinity. */
async function scalarMultX(k: CryptoKey, p: AffinePoint): Promise<Uint8Array<ArrayBuffer>> {
  try {
    return new Uint8Array(await subtle().deriveBits({ name: "ECDH", public: await importPoint(p) }, k, 256));
  } catch {
    throw new LinkProtocolError(t("Invalid device-link message"));
  }
}

// ───────────────────────────── CPace framing ─────────────────────────────

const DSI = utf8("CPaceP256_XMD:SHA-256_SSWU_NU_");
const GEN_DST = utf8("CPaceP256_XMD:SHA-256_SSWU_NU__DST");
const CI = utf8("OpenPassword device link v2");

function leb128(n: number): Uint8Array {
  const out: number[] = [];
  do {
    let b = n & 0x7f;
    n >>>= 7;
    if (n) b |= 0x80;
    out.push(b);
  } while (n);
  return new Uint8Array(out);
}
const prependLen = (b: Uint8Array) => concatBytes(leb128(b.length), b);
const lvCat = (...parts: Uint8Array[]) => concatBytes(...parts.map(prependLen));

function generatorString(prs: Uint8Array, sid: Uint8Array): Uint8Array {
  const zpad = Math.max(0, 64 - 1 - prependLen(prs).length - prependLen(DSI).length);
  return lvCat(DSI, prs, new Uint8Array(zpad), CI, sid);
}

async function generator(code: string, sid: Uint8Array): Promise<AffinePoint> {
  return encodeToCurveP256(generatorString(utf8(normalizeLinkCode(code)), sid), GEN_DST);
}

async function hkdf(ikm: Uint8Array<ArrayBuffer>, info: string, bytes = 32): Promise<Uint8Array<ArrayBuffer>> {
  const k = await subtle().importKey("raw", ikm, "HKDF", false, ["deriveBits"]);
  return new Uint8Array(await subtle().deriveBits({ name: "HKDF", hash: "SHA-256", salt: new Uint8Array(0), info: utf8(info) }, k, bytes * 8));
}

async function hmac(key: Uint8Array<ArrayBuffer>, data: Uint8Array<ArrayBuffer>): Promise<Uint8Array<ArrayBuffer>> {
  const k = await subtle().importKey("raw", key, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return new Uint8Array(await subtle().sign("HMAC", k, data));
}

function equalBytes(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let r = 0;
  for (let i = 0; i < a.length; i++) r |= a[i] ^ b[i];
  return r === 0;
}

// ───────────────────────────── codes ─────────────────────────────

export const LINK_CODE_LENGTH = 6;

/** 6 characters from the Secret Key alphabet (no 0/1/I/O): 30 bits. */
export function generateLinkCode(): string {
  return Array.from({ length: LINK_CODE_LENGTH }, () => SECRET_KEY_ALPHABET[randomInt(32)]).join("");
}

export function normalizeLinkCode(code: string): string {
  return code.toUpperCase().replace(/[^0-9A-Z]/g, "");
}

export function isValidLinkCode(code: string): boolean {
  const n = normalizeLinkCode(code);
  return n.length === LINK_CODE_LENGTH && [...n].every((c) => SECRET_KEY_ALPHABET.includes(c));
}

/** "ABC-DEF" */
export const formatLinkCode = (code: string) => {
  const n = normalizeLinkCode(code);
  return `${n.slice(0, 3)}-${n.slice(3)}`;
};

// ───────────────────────────── protocol ─────────────────────────────

/** The device link didn't verify: the code was different on the two devices, or someone changed the messages. */
export class LinkCodeMismatchError extends Error {
  constructor(message = t("The code entered on the new device didn't match.")) {
    super(message);
  }
}

/** A message that isn't a valid point, or that doesn't verify. */
export class LinkProtocolError extends Error {}

/**
 * What both sides need to agree on. Each round (attempt) gets a fresh nonce from the approver, which makes its session
 * id unique: nothing from one round verifies in another.
 */
export interface LinkContext {
  /** the account owner's user id */
  userId: string;
  /** the new device's request id */
  deviceId: string;
}

/** approver → new device (relayed by the server) */
export interface LinkMessageA {
  /** base64url x-coordinate of ya·G */
  y: string;
  /** base64url 16 random bytes, part of the session id */
  nonce: string;
  /** base64url ML-KEM-768 encapsulation key (1184 bytes), fresh for this round */
  kem: string;
}

/** new device → approver */
export interface LinkMessageB {
  y: string;
  /** base64url HMAC proving the new device used the same code */
  confirm: string;
  /** base64url ML-KEM-768 ciphertext (1088 bytes) for the approver's key */
  kem: string;
}

/** approver → new device, once the code checked out */
export interface LinkMessageFinal {
  confirm: string;
  payload: EncBlob;
}

export interface LinkPayload {
  /** base64 raw account symmetric key */
  symKey: string;
  /** RFC 7638 thumbprint (base64url) of the account's public key, so the new device can check the keyset it's served */
  publicKeyThumbprint: string;
}

async function sessionId(ctx: LinkContext, nonce: string): Promise<Uint8Array<ArrayBuffer>> {
  return sha256(lvCat(utf8("OPW-LINK-SID-v2"), utf8(ctx.userId), utf8(ctx.deviceId), fromB64(nonce)));
}

const AD_A = utf8("approver");
const AD_B = utf8("device");

interface KemExchange {
  ek: Uint8Array;
  ct: Uint8Array;
  ss: Uint8Array;
}

async function deriveSession(sid: Uint8Array, k: Uint8Array, ya: Uint8Array, yb: Uint8Array, kem: KemExchange) {
  const transcript = concatBytes(lvCat(ya, AD_A), lvCat(kem.ek), lvCat(yb, AD_B), lvCat(kem.ct));
  const isk = await sha256(concatBytes(lvCat(concatBytes(DSI, utf8("_ISK")), sid, k, kem.ss), transcript));
  const h = await sha256(concatBytes(sid, transcript));
  const [kA, kB, kE] = await Promise.all([hkdf(isk, "OPW-LINK-CONFIRM-A"), hkdf(isk, "OPW-LINK-CONFIRM-B"), hkdf(isk, "OPW-LINK-ENC")]);
  return {
    confirmA: () => hmac(kA, concatBytes(utf8("A"), h)),
    confirmB: () => hmac(kB, concatBytes(utf8("B"), h)),
    encKey: () => importAesKey(kE),
    aad: `OPW-LINK-PAYLOAD:${toHex(h)}`,
  };
}

function decodeX(b64: string): bigint {
  let raw: Uint8Array;
  try {
    raw = fromB64(String(b64));
  } catch {
    throw new LinkProtocolError(t("Invalid device-link message"));
  }
  if (raw.length !== 32) throw new LinkProtocolError(t("Invalid device-link message"));
  return bytesToBig(raw);
}

function decodeKem(b64: unknown, length: number): Uint8Array<ArrayBuffer> {
  let raw: Uint8Array<ArrayBuffer>;
  try {
    raw = fromB64(String(b64));
  } catch {
    throw new LinkProtocolError(t("Invalid device-link message"));
  }
  if (raw.length !== length) throw new LinkProtocolError(t("Invalid device-link message"));
  return raw;
}

/** JWK thumbprint (RFC 7638's construction over an AKP key's required members: alg, kty, pub). */
export async function jwkThumbprint(jwk: Pick<PublicKeyJwk, "pub">): Promise<string> {
  return toB64Url(await sha256(JSON.stringify({ alg: "X-Wing", kty: "AKP", pub: toB64Url(fromB64(jwk.pub)) })));
}

/** Approver, step 1: a fresh code (shown to the person) and the first message. Keep `state` in memory only. */
export async function linkApproverStart(ctx: LinkContext, code = generateLinkCode()) {
  if (!isValidLinkCode(code)) throw new Error(t("Invalid link code"));
  const nonce = toB64Url(randomBytes(16));
  const sid = await sessionId(ctx, nonce);
  const g = await generator(code, sid);
  const ya = (await subtle().generateKey(ECDH, false, ["deriveBits"])) as CryptoKeyPair;
  const Ya = await scalarMultX(ya.privateKey, g);
  const kem = ml_kem768.keygen();
  const ek = new Uint8Array(kem.publicKey);
  const message: LinkMessageA = { y: toB64Url(Ya), nonce, kem: toB64Url(ek) };
  return { code: normalizeLinkCode(code), message, state: { ctx, sid, ya: ya.privateKey, Ya, ek, dk: new Uint8Array(kem.secretKey) } };
}
export type LinkApproverState = Awaited<ReturnType<typeof linkApproverStart>>["state"];

/**
 * Approver, step 2: checks the new device's confirmation and, only if it proves the same code was used, encrypts the
 * account key for it. Throws LinkCodeMismatchError otherwise (then start a new round with a new code).
 */
export async function linkApproverFinish(state: LinkApproverState, reply: LinkMessageB, secret: { symKey: Uint8Array; publicKey: Pick<PublicKeyJwk, "pub"> }): Promise<LinkMessageFinal> {
  const Yb = decodeX(reply.y);
  if (equalBytes(bigToBytes(Yb, 32), state.Ya)) throw new LinkCodeMismatchError();
  const k = await scalarMultX(state.ya, liftX(Yb));
  const ct = decodeKem(reply.kem, ml_kem768.lengths.cipherText!);
  const ss = new Uint8Array(ml_kem768.decapsulate(ct, state.dk));
  const s = await deriveSession(state.sid, k, state.Ya, bigToBytes(Yb, 32), { ek: state.ek, ct, ss });
  let given: Uint8Array;
  try {
    given = fromB64(String(reply.confirm));
  } catch {
    throw new LinkCodeMismatchError();
  }
  if (!equalBytes(await s.confirmB(), given)) throw new LinkCodeMismatchError();
  const payload: LinkPayload = { symKey: toB64(secret.symKey), publicKeyThumbprint: await jwkThumbprint(secret.publicKey) };
  return { confirm: toB64Url(await s.confirmA()), payload: await encryptJSON(await s.encKey(), payload, s.aad) };
}

/** New device, step 1: the person typed the code shown on the approving device. */
export async function linkDeviceRespond(ctx: LinkContext, code: string, msg_: LinkMessageA) {
  if (!isValidLinkCode(code)) throw new LinkCodeMismatchError(t("Enter the 6-character code shown on your other device."));
  const sid = await sessionId(ctx, msg_.nonce);
  const Ya = decodeX(msg_.y);
  const g = await generator(code, sid);
  const yb = (await subtle().generateKey(ECDH, false, ["deriveBits"])) as CryptoKeyPair;
  const Yb = await scalarMultX(yb.privateKey, g);
  if (equalBytes(Yb, bigToBytes(Ya, 32))) throw new LinkProtocolError(t("Invalid device-link message"));
  const k = await scalarMultX(yb.privateKey, liftX(Ya));
  const ek = decodeKem(msg_.kem, ml_kem768.lengths.publicKey!);
  let kem: { cipherText: Uint8Array; sharedSecret: Uint8Array };
  try {
    kem = ml_kem768.encapsulate(ek); // includes FIPS 203's check of the encapsulation key
  } catch {
    throw new LinkProtocolError(t("Invalid device-link message"));
  }
  const s = await deriveSession(sid, k, bigToBytes(Ya, 32), Yb, { ek, ct: kem.cipherText, ss: kem.sharedSecret });
  const message: LinkMessageB = { y: toB64Url(Yb), confirm: toB64Url(await s.confirmB()), kem: toB64Url(kem.cipherText) };
  return { message, state: { session: s } };
}
export type LinkDeviceState = Awaited<ReturnType<typeof linkDeviceRespond>>["state"];

/**
 * New device, step 2: checks the approver's confirmation and opens the account key. Throws LinkCodeMismatchError when
 * the confirmation doesn't verify (the approver didn't know the code: don't use anything it sent).
 */
export async function linkDeviceOpen(state: LinkDeviceState, msg_: LinkMessageFinal): Promise<{ symKey: Uint8Array<ArrayBuffer>; publicKeyThumbprint: string }> {
  let given: Uint8Array;
  try {
    given = fromB64(String(msg_.confirm));
  } catch {
    throw new LinkCodeMismatchError(t("The approving device couldn't be verified."));
  }
  if (!equalBytes(await state.session.confirmA(), given)) throw new LinkCodeMismatchError(t("The approving device couldn't be verified."));
  const p = await decryptJSON<LinkPayload>(await state.session.encKey(), msg_.payload, state.session.aad);
  const symKey = fromB64(p.symKey);
  if (symKey.length !== 32) throw new LinkProtocolError(t("Invalid account key"));
  return { symKey, publicKeyThumbprint: p.publicKeyThumbprint };
}
