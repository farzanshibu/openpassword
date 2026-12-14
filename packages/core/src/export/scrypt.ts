/**
 * scrypt (RFC 7914) in plain TypeScript, for passphrase-encrypted exports. PBKDF2-HMAC-SHA256 comes from
 * WebCrypto; the memory-hard ROMix (Salsa20/8 BlockMix) runs here. Works in browsers, Node, Bun and React Native
 * (with WebCrypto). Yields to the event loop every few thousand iterations so a page stays responsive.
 */
import { utf8 } from "../encoding.ts";

export interface ScryptParams {
  /** CPU/memory cost, a power of two */
  N: number;
  r: number;
  p: number;
}

/** OWASP's recommended minimum for scrypt: 128 MiB of memory (N=2^17, r=8, p=1). */
export const SCRYPT_DEFAULTS: ScryptParams = { N: 131072, r: 8, p: 1 };

async function pbkdf2(password: Uint8Array<ArrayBuffer>, salt: Uint8Array<ArrayBuffer>, bytes: number): Promise<Uint8Array<ArrayBuffer>> {
  const subtle = globalThis.crypto.subtle;
  const key = await subtle.importKey("raw", password, "PBKDF2", false, ["deriveBits"]);
  return new Uint8Array(await subtle.deriveBits({ name: "PBKDF2", hash: "SHA-256", salt, iterations: 1 }, key, bytes * 8));
}

function salsa208(B: Uint32Array, x: Uint32Array) {
  for (let i = 0; i < 16; i++) x[i] = B[i];
  const R = (a: number, b: number) => (a << b) | (a >>> (32 - b));
  for (let i = 0; i < 8; i += 2) {
    x[4] ^= R(x[0] + x[12], 7);
    x[8] ^= R(x[4] + x[0], 9);
    x[12] ^= R(x[8] + x[4], 13);
    x[0] ^= R(x[12] + x[8], 18);
    x[9] ^= R(x[5] + x[1], 7);
    x[13] ^= R(x[9] + x[5], 9);
    x[1] ^= R(x[13] + x[9], 13);
    x[5] ^= R(x[1] + x[13], 18);
    x[14] ^= R(x[10] + x[6], 7);
    x[2] ^= R(x[14] + x[10], 9);
    x[6] ^= R(x[2] + x[14], 13);
    x[10] ^= R(x[6] + x[2], 18);
    x[3] ^= R(x[15] + x[11], 7);
    x[7] ^= R(x[3] + x[15], 9);
    x[11] ^= R(x[7] + x[3], 13);
    x[15] ^= R(x[11] + x[7], 18);
    x[1] ^= R(x[0] + x[3], 7);
    x[2] ^= R(x[1] + x[0], 9);
    x[3] ^= R(x[2] + x[1], 13);
    x[0] ^= R(x[3] + x[2], 18);
    x[6] ^= R(x[5] + x[4], 7);
    x[7] ^= R(x[6] + x[5], 9);
    x[4] ^= R(x[7] + x[6], 13);
    x[5] ^= R(x[4] + x[7], 18);
    x[11] ^= R(x[10] + x[9], 7);
    x[8] ^= R(x[11] + x[10], 9);
    x[9] ^= R(x[8] + x[11], 13);
    x[10] ^= R(x[9] + x[8], 18);
    x[12] ^= R(x[15] + x[14], 7);
    x[13] ^= R(x[12] + x[15], 9);
    x[14] ^= R(x[13] + x[12], 13);
    x[15] ^= R(x[14] + x[13], 18);
  }
  for (let i = 0; i < 16; i++) B[i] = (B[i] + x[i]) | 0;
}

/** BlockMix with Salsa20/8: B (2r × 16 words) → Y, then Y's even blocks followed by its odd blocks back into B. */
function blockMix(B: Uint32Array, Y: Uint32Array, r: number, X: Uint32Array, x: Uint32Array) {
  X.set(B.subarray((2 * r - 1) * 16, 2 * r * 16));
  for (let i = 0; i < 2 * r; i++) {
    for (let j = 0; j < 16; j++) X[j] ^= B[i * 16 + j];
    salsa208(X, x);
    Y.set(X, i * 16);
  }
  for (let i = 0; i < r; i++) B.set(Y.subarray(2 * i * 16, (2 * i + 1) * 16), i * 16);
  for (let i = 0; i < r; i++) B.set(Y.subarray((2 * i + 1) * 16, (2 * i + 2) * 16), (r + i) * 16);
}

const tick = () => new Promise<void>((res) => setTimeout(res, 0));

async function roMix(B: Uint32Array, N: number, r: number, onProgress?: (f: number) => void) {
  const words = 32 * r;
  const V = new Uint32Array(words * N);
  const Y = new Uint32Array(words);
  const X = new Uint32Array(16);
  const x = new Uint32Array(16);
  const step = Math.max(1, Math.floor(16384 / r));
  for (let i = 0; i < N; i++) {
    V.set(B, i * words);
    blockMix(B, Y, r, X, x);
    if (i % step === step - 1) {
      onProgress?.(i / (2 * N));
      await tick();
    }
  }
  for (let i = 0; i < N; i++) {
    const j = B[(2 * r - 1) * 16] & (N - 1);
    for (let k = 0; k < words; k++) B[k] ^= V[j * words + k];
    blockMix(B, Y, r, X, x);
    if (i % step === step - 1) {
      onProgress?.(0.5 + i / (2 * N));
      await tick();
    }
  }
}

export async function scrypt(password: string | Uint8Array<ArrayBuffer>, salt: Uint8Array<ArrayBuffer>, params: ScryptParams, dkLen = 32, onProgress?: (fraction: number) => void): Promise<Uint8Array<ArrayBuffer>> {
  const { N, r, p } = params;
  if (!Number.isInteger(N) || N < 2 || (N & (N - 1)) !== 0) throw new Error("scrypt: N must be a power of two");
  if (!Number.isInteger(r) || r < 1 || !Number.isInteger(p) || p < 1 || p * r > 1 << 20) throw new Error("scrypt: bad r or p");
  if (N > 1 << 22 || 128 * r * N > 1 << 30) throw new Error("scrypt: parameters need too much memory");
  const pw = typeof password === "string" ? utf8(password) : password;
  const B = await pbkdf2(pw, salt, p * 128 * r);
  // the spec's integers are little-endian; most platforms are too, but convert explicitly to be safe
  const dv = new DataView(B.buffer, B.byteOffset, B.length);
  const block = new Uint32Array(32 * r);
  for (let i = 0; i < p; i++) {
    for (let k = 0; k < 32 * r; k++) block[k] = dv.getUint32((i * 32 * r + k) * 4, true);
    await roMix(block, N, r, onProgress ? (f) => onProgress((i + f) / p) : undefined);
    for (let k = 0; k < 32 * r; k++) dv.setUint32((i * 32 * r + k) * 4, block[k], true);
  }
  onProgress?.(1);
  return pbkdf2(pw, B, dkLen);
}
