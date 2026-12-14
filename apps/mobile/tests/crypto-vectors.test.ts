/**
 * The vectors the app's on-device self-test (src/lib/selftest.ts, Settings → About → Crypto Self-Test) checks
 * react-native-quick-crypto against. Here Node's WebCrypto re-derives / re-opens them, so a stale or corrupted
 * vectors file fails in CI rather than on a phone.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { KeyRing, decryptFile, decryptItem, deriveKeys, getPassword, sha1Hex, srpVerifier, toB64, totp, unlockKeyset, type Keyset } from "@openpassword/core";

const v = JSON.parse(readFileSync(new URL("./crypto-vectors.json", import.meta.url), "utf8"));

test("2SKD (PBKDF2-SHA256 650k + HKDF) reproduces authKey and opens the keyset, vault key, item and file", async () => {
  const { encKey, authKey } = await deriveKeys(v.kdf.password, v.kdf.secretKey, v.kdf.email, v.kdf.salt, v.kdf.iterations);
  assert.equal(authKey, v.kdf.authKey);
  const ring = new KeyRing(await unlockKeyset(encKey, v.keyset as Keyset));
  const vk = await ring.vaultKey({ id: v.vault.id, encVaultKey: v.vault.encVaultKey });
  const item = await decryptItem(vk, { ...v.item, state: "active", version: 1, updatedAt: 0, deleted: false });
  assert.equal(getPassword(item), v.item.expect.password);
  assert.equal(toB64(await decryptFile(vk, Uint8Array.from(atob(v.file.enc), (c) => c.charCodeAt(0)), v.file)), v.file.plain);
});

test("SRP verifier, SHA-1 and TOTP vectors", async () => {
  assert.equal(srpVerifier(v.srp.authKey), v.srp.verifier);
  assert.equal(await sha1Hex(v.sha1.input), v.sha1.hex);
  const codes = [];
  for (const t of v.totp.times) codes.push((await totp({ ...v.totp, algorithm: "SHA-1" }, t)).code);
  assert.deepEqual(codes, v.totp.codes);
  // RFC 6238 appendix B, SHA-1, 8 digits
  assert.deepEqual(codes, ["94287082", "07081804", "89005924", "69279037"]);
});
