/**
 * SRP-6a (RFC 5054 style) over the 4096-bit group, SHA-256.
 *
 * x is the 256-bit auth key derived from password + Secret Key (see crypto.ts deriveKeys), so the
 * server stores only the verifier v = g^x mod N. Neither the password, the Secret Key nor anything
 * that lets the server decrypt data is ever sent; both sides prove knowledge of the session key K.
 *
 *   client → server  email                     server → client  salt, iterations, B, handshake id
 *   client → server  A, M1 = H(A | B | K)      server → client  M2 = H(A | M1 | K)
 */
import { SRP_G, SRP_N_HEX } from "./srp-group.ts";
import { concatBytes, fromB64, utf8 } from "./encoding.ts";

export const SRP_N = BigInt("0x" + SRP_N_HEX);
const N_BYTES = 512;
const g = SRP_G;

export function modPow(base: bigint, exp: bigint, mod: bigint): bigint {
  let result = 1n;
  let b = ((base % mod) + mod) % mod;
  let e = exp;
  while (e > 0n) {
    if (e & 1n) result = (result * b) % mod;
    e >>= 1n;
    b = (b * b) % mod;
  }
  return result;
}

export function bytesToBig(b: Uint8Array): bigint {
  let hex = "";
  for (const x of b) hex += x.toString(16).padStart(2, "0");
  return hex ? BigInt("0x" + hex) : 0n;
}

export function bigToBytes(n: bigint, length = N_BYTES): Uint8Array<ArrayBuffer> {
  let hex = n.toString(16);
  if (hex.length % 2) hex = "0" + hex;
  const raw = new Uint8Array(hex.length / 2);
  for (let i = 0; i < raw.length; i++) raw[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  if (raw.length >= length) return raw;
  const out = new Uint8Array(length);
  out.set(raw, length - raw.length);
  return out;
}

export const bigToHex = (n: bigint) => n.toString(16);
export const hexToBig = (h: string) => {
  if (!/^[0-9a-f]{1,1100}$/i.test(h)) throw new Error("Invalid SRP number");
  return BigInt("0x" + h);
};

async function H(...parts: Uint8Array[]): Promise<Uint8Array<ArrayBuffer>> {
  return new Uint8Array(await crypto.subtle.digest("SHA-256", concatBytes(...parts)));
}

async function Hn(...parts: Uint8Array[]): Promise<bigint> {
  return bytesToBig(await H(...parts));
}

const pad = (n: bigint) => bigToBytes(n, N_BYTES);
let kCache: bigint | null = null;
async function multiplier(): Promise<bigint> {
  kCache ??= await Hn(pad(SRP_N), pad(g));
  return kCache;
}

function randomBig(bytes = 32): bigint {
  const b = new Uint8Array(bytes);
  crypto.getRandomValues(b);
  return bytesToBig(b);
}

const toHex = (b: Uint8Array) => Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");

/** v = g^x mod N, where x is the auth key. Hex encoded. */
export function srpVerifier(authKeyB64: string): string {
  const x = bytesToBig(fromB64(authKeyB64));
  return bigToHex(modPow(g, x, SRP_N));
}

// ───────────────────────────── client ─────────────────────────────

export interface SrpClientProof {
  A: string; // hex
  M1: string; // hex
  /** expected server proof; compare with the server's M2 to authenticate the server */
  M2: string;
  /** shared session key (hex) */
  K: string;
}

export async function srpClientProof(authKeyB64: string, Bhex: string): Promise<SrpClientProof> {
  const B = hexToBig(Bhex);
  if (B % SRP_N === 0n) throw new Error("Invalid server value");
  const x = bytesToBig(fromB64(authKeyB64));
  const k = await multiplier();
  let a = 0n;
  let A = 0n;
  while (A === 0n) {
    a = randomBig(32);
    A = modPow(g, a, SRP_N);
  }
  const u = await Hn(pad(A), pad(B));
  if (u === 0n) throw new Error("Invalid server value");
  const base = (((B - ((k * modPow(g, x, SRP_N)) % SRP_N)) % SRP_N) + SRP_N) % SRP_N;
  const S = modPow(base, a + u * x, SRP_N);
  const K = await H(pad(S));
  const M1 = await H(pad(A), pad(B), K);
  const M2 = await H(pad(A), M1, K);
  return { A: bigToHex(A), M1: toHex(M1), M2: toHex(M2), K: toHex(K) };
}

// ───────────────────────────── server ─────────────────────────────

export interface SrpServerHandshake {
  b: string; // hex, keep secret
  B: string; // hex, send to client
}

export async function srpServerStart(verifierHex: string): Promise<SrpServerHandshake> {
  const v = hexToBig(verifierHex);
  const k = await multiplier();
  let b = 0n;
  let B = 0n;
  while (B === 0n) {
    b = randomBig(32);
    B = ((k * v) % SRP_N + modPow(g, b, SRP_N)) % SRP_N;
  }
  return { b: bigToHex(b), B: bigToHex(B) };
}

/** Verifies the client proof. Returns the server proof M2 when it matches, otherwise null. */
export async function srpServerVerify(verifierHex: string, h: SrpServerHandshake, Ahex: string, M1hex: string): Promise<{ M2: string; K: string } | null> {
  const A = hexToBig(Ahex);
  if (A % SRP_N === 0n) return null;
  const B = hexToBig(h.B);
  const b = hexToBig(h.b);
  const v = hexToBig(verifierHex);
  const u = await Hn(pad(A), pad(B));
  if (u === 0n) return null;
  const S = modPow((A * modPow(v, u, SRP_N)) % SRP_N, b, SRP_N);
  const K = await H(pad(S));
  const expected = await H(pad(A), pad(B), K);
  if (!timingSafeEqualHex(toHex(expected), M1hex.toLowerCase())) return null;
  const M2 = await H(pad(A), expected, K);
  return { M2: toHex(M2), K: toHex(K) };
}

function timingSafeEqualHex(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let r = 0;
  for (let i = 0; i < a.length; i++) r |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return r === 0;
}

/** Deterministic fake verifier for unknown emails, so the handshake looks the same either way. */
export async function srpDecoyVerifier(seed: string): Promise<string> {
  return bigToHex(modPow(g, await Hn(utf8("decoy:" + seed)), SRP_N));
}
