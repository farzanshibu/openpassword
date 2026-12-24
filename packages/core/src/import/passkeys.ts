/** Passkeys in import/export files: PKCS#8 private keys (CXF, Bitwarden) ↔ OpenPassword's PasskeyData (JWK). */
import { newId } from "../crypto.ts";
import { fromB64, toB64Url } from "../encoding.ts";
import { isAkpJwk, mlDsaFromPkcs8, mlDsaPkcs8 } from "../mldsa.ts";
import { coseEc2PublicKey, coseMlDsaPublicKey } from "../passkey.ts";
import type { Field, PasskeyData } from "../types.ts";

const EC = { name: "ECDSA", namedCurve: "P-256" } as const;
const subtle = () => globalThis.crypto.subtle;

export interface PasskeyInput {
  /** base64url */
  credentialId: string;
  rpId: string;
  rpName?: string;
  /** base64url */
  userHandle: string;
  userName?: string;
  userDisplayName?: string;
  /** ASN.1 DER PKCS#8 private key: ES256 (P-256), or ML-DSA as a seed */
  pkcs8: Uint8Array<ArrayBuffer>;
  createdAt?: number;
  signCount?: number;
  /** the PRF secrets, base64url */
  hmac?: PasskeyData["hmac"];
}

/** Throws when the key is neither a P-256 private key nor an ML-DSA seed. */
export async function passkeyFromPkcs8(o: PasskeyInput): Promise<PasskeyData> {
  const akp = mlDsaFromPkcs8(o.pkcs8);
  let jwk: JsonWebKey;
  let cose: Uint8Array;
  if (akp) {
    jwk = akp as unknown as JsonWebKey;
    cose = coseMlDsaPublicKey(akp);
  } else {
    const { x, y, d } = await subtle().exportKey("jwk", await subtle().importKey("pkcs8", o.pkcs8, EC, true, ["sign"]));
    if (!x || !y || !d) throw new Error("not an EC private key");
    jwk = { kty: "EC", crv: "P-256", x, y, d };
    cose = coseEc2PublicKey(fromB64(x), fromB64(y));
  }
  return {
    credentialId: o.credentialId,
    rpId: o.rpId,
    rpName: o.rpName || o.rpId,
    userHandle: o.userHandle,
    userName: o.userName ?? "",
    userDisplayName: o.userDisplayName ?? "",
    privateKeyJwk: jwk,
    publicKeyCose: toB64Url(cose),
    signCount: o.signCount ?? 0,
    createdAt: o.createdAt ?? Date.now(),
    ...(o.hmac ? { hmac: o.hmac } : {}),
  };
}

export async function passkeyToPkcs8(p: PasskeyData): Promise<Uint8Array<ArrayBuffer>> {
  const own: unknown = p.privateKeyJwk;
  if (isAkpJwk(own)) return mlDsaPkcs8(own);
  const { kty, crv, x, y, d } = p.privateKeyJwk;
  const key = await subtle().importKey("jwk", { kty, crv, x, y, d }, EC, true, ["sign"]);
  return new Uint8Array(await subtle().exportKey("pkcs8", key));
}

export const passkeyField = (p: PasskeyData): Field => ({ id: newId(), type: "passkey", label: "passkey", value: p.userName || p.rpId, passkey: p });

/** A credential id in either base64url or a UUID string (Bitwarden stores UUID-shaped ids as GUIDs). */
export function credentialIdB64(id: string): string {
  const s = id.trim();
  if (/^b64\./.test(s)) return s.slice(4);
  if (/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(s)) {
    const hex = s.replace(/-/g, "");
    return toB64Url(new Uint8Array(hex.match(/../g)!.map((h) => parseInt(h, 16))));
  }
  return toB64Url(fromB64(s));
}
