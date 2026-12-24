/**
 * Writes tests/mldsa-vectors.json: post-quantum passkeys made and used by @openpassword/core, for the native signers
 * (tests/native/mldsa.swift, OpwWebAuthnTest.kt).
 *   node --experimental-strip-types --no-warnings tests/gen-mldsa-vectors.ts
 */
import { writeFileSync } from "node:fs";
import { assertPasskey, createPasskey, mlDsaCose, sha256, toB64Url, type AkpJwk, type MlDsaName } from "../../../packages/core/src/index.ts";

const out = [];
for (const alg of ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"] as MlDsaName[]) {
  const c = await createPasskey({ rp: { id: "example.com", name: "Example" }, user: { id: "dXNlci1oYW5kbGU", name: "alice@example.com" }, challenge: "Y2hhbGxlbmdl", origin: "https://example.com", alg: mlDsaCose(alg), now: 0 });
  const a = await assertPasskey(c.passkey, { challenge: "YXNzZXJ0", origin: "https://example.com" });
  const jwk = c.passkey.privateKeyJwk as unknown as AkpJwk;
  out.push({
    alg,
    cose: mlDsaCose(alg),
    seed: jwk.priv,
    pub: jwk.pub,
    publicKeyCose: c.passkey.publicKeyCose,
    spki: toB64Url(c.publicKeySpki),
    credentialId: c.passkey.credentialId,
    userHandle: c.passkey.userHandle,
    clientDataHash: toB64Url(await sha256(a.clientDataJSON)),
    authenticatorData: toB64Url(a.authenticatorData),
    signature: toB64Url(a.signature),
  });
}
writeFileSync(new URL("./mldsa-vectors.json", import.meta.url), JSON.stringify(out, null, 1) + "\n");
console.log("wrote tests/mldsa-vectors.json");
