/**
 * Runtime globals @openpassword/core needs on Hermes:
 *  - globalThis.crypto (getRandomValues + crypto.subtle) from react-native-quick-crypto: OpenSSL through JSI, so
 *    PBKDF2 at 650,000 iterations, ECDSA P-256, HKDF and AES-GCM all run natively.
 *    X-Wing / ML-KEM (packages/core/src/kem.ts) are @noble/post-quantum, in JavaScript, and only need getRandomValues. Verified against
 *    Node's WebCrypto with the vectors in tests/crypto-vectors.json (see src/lib/selftest.ts).
 *  - TextEncoder/TextDecoder (Hermes ships TextEncoder; TextDecoder is added here only if it's missing).
 * URL, URLSearchParams, structuredClone and fetch come from Expo's WinterCG runtime.
 */
import { install } from "react-native-quick-crypto";

install();

if (typeof globalThis.TextDecoder === "undefined") {
  class Utf8Decoder {
    readonly encoding = "utf-8";
    decode(input?: ArrayBuffer | ArrayBufferView): string {
      if (!input) return "";
      const b =
        input instanceof ArrayBuffer ? new Uint8Array(input) : new Uint8Array(input.buffer, input.byteOffset, input.byteLength);
      let out = "";
      let i = 0;
      while (i < b.length) {
        const c = b[i++];
        let cp: number;
        if (c < 0x80) cp = c;
        else if (c >= 0xc0 && c < 0xe0) cp = ((c & 0x1f) << 6) | (b[i++] & 0x3f);
        else if (c >= 0xe0 && c < 0xf0) cp = ((c & 0x0f) << 12) | ((b[i++] & 0x3f) << 6) | (b[i++] & 0x3f);
        else cp = ((c & 0x07) << 18) | ((b[i++] & 0x3f) << 12) | ((b[i++] & 0x3f) << 6) | (b[i++] & 0x3f);
        out += String.fromCodePoint(cp);
      }
      return out;
    }
  }
  (globalThis as unknown as { TextDecoder: unknown }).TextDecoder = Utf8Decoder;
}
