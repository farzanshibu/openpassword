/**
 * Crypto self-test: proves that react-native-quick-crypto's WebCrypto produces exactly what Node's WebCrypto
 * produced for the same inputs (tests/crypto-vectors.json, made by tests/gen-vectors.ts), through the real
 * @openpassword/core code paths. Run from Settings → About → Crypto self-test; results are also logged to the console.
 */
import {
  KeyRing,
  assertPasskey,
  decryptFile,
  decryptItem,
  deriveKeys,
  ecdsaDerToRaw,
  encryptItem,
  fromB64,
  fromUtf8,
  getPassword,
  getUsername,
  sha1Hex,
  sha256,
  srpClientProof,
  srpVerifier,
  toB64,
  toHex,
  totp,
  unlockKeyset,
  wrapVaultKey,
  createPasskey,
  concatBytes,
  type Keyset,
  type PasskeyData,
} from "@openpassword/core";
import vectors from "../../tests/crypto-vectors.json";

export interface SelfTestResult {
  name: string;
  ok: boolean;
  ms: number;
  detail?: string;
}

async function check(name: string, fn: () => Promise<boolean | string>): Promise<SelfTestResult> {
  const t = Date.now();
  try {
    const r = await fn();
    return { name, ok: r === true, ms: Date.now() - t, detail: typeof r === "string" ? r : undefined };
  } catch (e) {
    return { name, ok: false, ms: Date.now() - t, detail: e instanceof Error ? e.message : String(e) };
  }
}

export async function runSelfTest(): Promise<SelfTestResult[]> {
  const v = vectors;
  const out: SelfTestResult[] = [];
  const subtle = globalThis.crypto.subtle;
  let encKey: CryptoKey | null = null;
  let ring: KeyRing | null = null;
  let vaultKey: CryptoKey | null = null;

  out.push(
    await check("PBKDF2-SHA256 650k + HKDF (2SKD authKey)", async () => {
      const k = await deriveKeys(v.kdf.password, v.kdf.secretKey, v.kdf.email, v.kdf.salt, v.kdf.iterations);
      encKey = k.encKey;
      return k.authKey === v.kdf.authKey || `got ${k.authKey}`;
    }),
  );
  out.push(
    await check("AES-GCM + X-Wing seed (unlock keyset)", async () => {
      if (!encKey) return "no encKey";
      const keys = await unlockKeyset(encKey, v.keyset as unknown as Keyset);
      ring = new KeyRing(keys);
      return true;
    }),
  );
  out.push(
    await check("X-Wing unwrap vault key + decrypt item", async () => {
      if (!ring) return "no keyring";
      vaultKey = await ring.vaultKey({ id: v.vault.id, encVaultKey: v.vault.encVaultKey });
      const item = await decryptItem(vaultKey, { ...v.item, state: "active", version: 1, updatedAt: 0, deleted: false });
      const ok = item.title === v.item.expect.title && getUsername(item) === v.item.expect.username && getPassword(item) === v.item.expect.password;
      return ok || `got ${item.title}/${getUsername(item)}`;
    }),
  );
  out.push(
    await check("X-Wing wrap (JWK public key) → unwrap round trip", async () => {
      if (!ring || !vaultKey) return "no keys";
      const wrapped = await wrapVaultKey(vaultKey, (ring as KeyRing).keys.publicKey);
      const r2 = new KeyRing((ring as KeyRing).keys);
      const k2 = await r2.vaultKey({ id: "x", encVaultKey: wrapped });
      const a = new Uint8Array(await subtle.exportKey("raw", k2));
      const b = new Uint8Array(await subtle.exportKey("raw", vaultKey));
      return toHex(a) === toHex(b);
    }),
  );
  out.push(
    await check("AES-GCM encrypt item → decrypt", async () => {
      if (!vaultKey) return "no vault key";
      const item = await decryptItem(vaultKey, { ...v.item, state: "active", version: 1, updatedAt: 0, deleted: false });
      const { enc } = await encryptItem(vaultKey, item);
      const back = await decryptItem(vaultKey, { ...v.item, enc, state: "active", version: 1, updatedAt: 0, deleted: false });
      return back.title === item.title;
    }),
  );
  out.push(
    await check("AES-GCM file attachment (iv‖ct)", async () => {
      if (!vaultKey) return "no vault key";
      const plain = await decryptFile(vaultKey, fromB64(v.file.enc), v.file);
      return toB64(plain) === v.file.plain;
    }),
  );
  out.push(await check("SHA-256", async () => toHex(await sha256(v.sha256.input)) === v.sha256.hex));
  out.push(await check("SHA-1 (Watchtower k-anonymity)", async () => (await sha1Hex(v.sha1.input)) === v.sha1.hex));
  out.push(
    await check("HMAC-SHA1 TOTP (RFC 6238 times)", async () => {
      const codes = [];
      for (const t of v.totp.times) codes.push((await totp({ ...v.totp, algorithm: "SHA-1" }, t)).code);
      return codes.join(",") === v.totp.codes.join(",") || codes.join(",");
    }),
  );
  out.push(await check("SRP verifier (BigInt modPow, 4096-bit)", async () => srpVerifier(v.srp.authKey) === v.srp.verifier));
  out.push(
    await check("SRP client proof (timing)", async () => {
      const p = await srpClientProof(v.srp.authKey, v.srp.verifier.slice(0, 900));
      return p.M1.length === 64;
    }),
  );
  out.push(
    await check("ECDSA P-256 verify Node's passkey assertion", async () => {
      const spki = fromB64(v.passkey.spki);
      const pub = await subtle.importKey("spki", spki, { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
      const signed = concatBytes(fromB64(v.passkey.assertion.authenticatorData), await sha256(fromB64(v.passkey.assertion.clientDataJSON)));
      const sig = ecdsaDerToRaw(fromB64(v.passkey.assertion.signature));
      return subtle.verify({ name: "ECDSA", hash: "SHA-256" }, pub, sig, signed);
    }),
  );
  out.push(
    await check("ECDSA P-256 sign (stored JWK) → verify", async () => {
      const pk = v.passkey.data as unknown as PasskeyData;
      const a = await assertPasskey(pk, { challenge: "dGVzdA", origin: "https://example.com" });
      const pub = await subtle.importKey("spki", fromB64(v.passkey.spki), { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
      const signed = concatBytes(a.authenticatorData, await sha256(a.clientDataJSON));
      return subtle.verify({ name: "ECDSA", hash: "SHA-256" }, pub, ecdsaDerToRaw(a.signature), signed);
    }),
  );
  out.push(
    await check("ECDSA P-256 generate (new passkey)", async () => {
      const c = await createPasskey({ rp: { id: "example.com" }, user: { id: "dQ", name: "u" }, challenge: "Yw", origin: "https://example.com" });
      return c.attestationObject.length > 100 && fromUtf8(c.clientDataJSON).includes("webauthn.create");
    }),
  );
  for (const r of out) console.log(`[selftest] ${r.ok ? "PASS" : "FAIL"} ${r.name} (${r.ms} ms)${r.detail ? " — " + r.detail : ""}`);
  return out;
}
