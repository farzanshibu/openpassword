/** Checks with @openpassword/core what tests/native/mldsa.swift signed and created. Argument: its output file. */
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { ml_dsa65, ml_dsa87 } from "@noble/post-quantum/ml-dsa.js";
import { coseMlDsaPublicKey, fromB64, mlDsaFromSeed, toB64Url, type MlDsaName } from "@openpassword/core";

const made = JSON.parse(readFileSync(process.argv[2], "utf8")) as { alg: MlDsaName; pub: string; seed?: string; message: string; signature: string; publicKeyCose?: string }[];
assert.equal(made.length, 4);
for (const m of made) {
  const impl = m.alg === "ML-DSA-87" ? ml_dsa87 : ml_dsa65;
  assert.ok(impl.verify(fromB64(m.signature), fromB64(m.message), fromB64(m.pub)), `${m.alg}: core accepts CryptoKit's signature`);
  if (!m.seed) continue;
  const jwk = mlDsaFromSeed(m.alg, fromB64(m.seed));
  assert.equal(jwk.pub, m.pub, "same public key from the stored seed");
  assert.equal(toB64Url(coseMlDsaPublicKey(jwk)), m.publicKeyCose, "same COSE key");
}
console.log("ML-DSA signatures made in Swift verify in core: ok");
