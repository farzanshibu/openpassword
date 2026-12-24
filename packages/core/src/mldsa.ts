/**
 * ML-DSA (FIPS 204) keys for post-quantum passkeys, from @noble/post-quantum. Stored as the "AKP" JWK of
 * draft-ietf-cose-dilithium: { kty: "AKP", alg, pub, priv } with the 32-byte seed as `priv`.
 */
import { ml_dsa44, ml_dsa65, ml_dsa87 } from "@noble/post-quantum/ml-dsa.js";
import { concatBytes, fromB64, toB64Url } from "./encoding.ts";
import { randomBytes } from "./crypto.ts";

export type MlDsaName = "ML-DSA-44" | "ML-DSA-65" | "ML-DSA-87";
/** COSE algorithm id, and the last byte of the OID 2.16.840.1.101.3.4.3.x */
const SETS = {
  "ML-DSA-44": { cose: -48, oid: 0x11, impl: ml_dsa44 },
  "ML-DSA-65": { cose: -49, oid: 0x12, impl: ml_dsa65 },
  "ML-DSA-87": { cose: -50, oid: 0x13, impl: ml_dsa87 },
} as const;

export interface AkpJwk {
  kty: "AKP";
  alg: MlDsaName;
  pub: string;
  priv: string;
}

export const mlDsaByCose = (cose: number): MlDsaName | null => (Object.keys(SETS) as MlDsaName[]).find((n) => SETS[n].cose === cose) ?? null;
export const mlDsaCose = (alg: MlDsaName): number => SETS[alg].cose;

export const isAkpJwk = (jwk: unknown): jwk is AkpJwk => {
  const j = jwk as Partial<AkpJwk> | null;
  return j?.kty === "AKP" && !!j.alg && j.alg in SETS && !!j.priv;
};

export function mlDsaFromSeed(alg: MlDsaName, seed: Uint8Array): AkpJwk {
  if (seed.length !== 32) throw new Error("ML-DSA seeds are 32 bytes");
  return { kty: "AKP", alg, pub: toB64Url(SETS[alg].impl.keygen(seed).publicKey), priv: toB64Url(seed) };
}
export const mlDsaGenerate = (alg: MlDsaName): AkpJwk => mlDsaFromSeed(alg, randomBytes(32));

export function mlDsaSign(jwk: AkpJwk, message: Uint8Array): Uint8Array<ArrayBuffer> {
  const { impl } = SETS[jwk.alg];
  return impl.sign(message, impl.keygen(fromB64(jwk.priv)).secretKey);
}

const der = (tag: number, ...body: Uint8Array[]) => {
  const b = concatBytes(...body);
  const len = b.length < 0x80 ? [b.length] : b.length < 0x100 ? [0x81, b.length] : [0x82, b.length >> 8, b.length & 0xff];
  return concatBytes(new Uint8Array([tag, ...len]), b);
};
const algId = (alg: MlDsaName) => der(0x30, der(0x06, new Uint8Array([0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, SETS[alg].oid])));

export const mlDsaSpki = (jwk: AkpJwk) => der(0x30, algId(jwk.alg), der(0x03, new Uint8Array([0]), fromB64(jwk.pub)));

/** PKCS#8 with the seed only (RFC 9881's recommended form) */
export const mlDsaPkcs8 = (jwk: AkpJwk) => der(0x30, der(0x02, new Uint8Array([0])), algId(jwk.alg), der(0x04, der(0x80, fromB64(jwk.priv))));

/** The key in a seed-only PKCS#8; null when it's something else. */
export function mlDsaFromPkcs8(bytes: Uint8Array): AkpJwk | null {
  for (const alg of Object.keys(SETS) as MlDsaName[]) {
    const like = mlDsaPkcs8({ kty: "AKP", alg, pub: "", priv: toB64Url(new Uint8Array(32)) });
    if (bytes.length === like.length && like.subarray(0, -32).every((b, i) => b === bytes[i])) return mlDsaFromSeed(alg, bytes.slice(-32));
  }
  return null;
}
