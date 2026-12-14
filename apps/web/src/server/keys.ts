import "server-only";
import { isPublicKeyJwk, isWrappedKey, type PublicKeyJwk } from "@openpassword/core";
import { HttpError } from "./http";

/**
 * Shape checks for the public-key material clients send (packages/core/src/kem.ts). The server can't open a wrapped
 * key; this keeps anything that isn't an X-Wing key or wrap out of the database.
 */
export function needPublicKey(value: unknown, message = "Invalid public key"): PublicKeyJwk {
  if (!isPublicKeyJwk(value)) throw new HttpError(400, "invalid", message);
  return { kty: "AKP", alg: "X-Wing", pub: value.pub };
}

export function needWrappedKey(value: unknown, message = "Invalid wrapped key"): string {
  if (!isWrappedKey(value)) throw new HttpError(400, "invalid", message);
  return value;
}
