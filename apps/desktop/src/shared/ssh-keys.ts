/**
 * SSH keys for the OpenPassword SSH agent: reading private keys as stored in SSH Key items (OpenSSH format, or
 * PKCS#1 / PKCS#8 / SEC1 PEM), their public key blobs, and agent-protocol signatures (draft-miller-ssh-agent).
 * Pure Node.js crypto — no secrets leave the process that calls these.
 */
import { createHash, createPrivateKey, createPublicKey, sign as cryptoSign, type KeyObject } from "node:crypto";
import { t } from "@openpassword/core/i18n/index";

// ── SSH wire encoding ──────────────────────────────────

export const u32 = (n: number) => {
  const b = Buffer.alloc(4);
  b.writeUInt32BE(n >>> 0);
  return b;
};
export const sshString = (b: Buffer | string) => {
  const buf = typeof b === "string" ? Buffer.from(b) : b;
  return Buffer.concat([u32(buf.length), buf]);
};
/** mpint: big-endian two's complement, minimal, with a leading 0 when the top bit is set */
export const mpint = (b: Buffer) => {
  let i = 0;
  while (i < b.length && b[i] === 0) i++;
  let v = b.subarray(i);
  if (v.length && v[0] & 0x80) v = Buffer.concat([Buffer.from([0]), v]);
  return sshString(v);
};

export class SshReader {
  o = 0;
  b: Buffer;
  constructor(b: Buffer) {
    this.b = b;
  }
  get left() {
    return this.b.length - this.o;
  }
  u8() {
    if (this.left < 1) throw new Error("truncated");
    return this.b[this.o++];
  }
  u32() {
    if (this.left < 4) throw new Error("truncated");
    const v = this.b.readUInt32BE(this.o);
    this.o += 4;
    return v;
  }
  bytes() {
    const n = this.u32();
    if (this.left < n) throw new Error("truncated");
    const v = this.b.subarray(this.o, this.o + n);
    this.o += n;
    return v;
  }
  str() {
    return this.bytes().toString("utf8");
  }
}

const b64u = (b: Buffer) => b.toString("base64url");
const fromB64u = (s: string) => Buffer.from(s, "base64url");

// ── keys ───────────────────────────────────────────────

export type SshKeyType = "ssh-ed25519" | "ssh-rsa" | "ecdsa-sha2-nistp256" | "ecdsa-sha2-nistp384" | "ecdsa-sha2-nistp521";

export interface SshPrivateKey {
  type: SshKeyType;
  /** the public key blob (as in authorized_keys, before base64) */
  publicBlob: Buffer;
  comment: string;
  key: KeyObject;
}

export class SshKeyError extends Error {}

const CURVES: Record<string, { ssh: SshKeyType; name: string; hash: string; size: number }> = {
  "P-256": { ssh: "ecdsa-sha2-nistp256", name: "nistp256", hash: "sha256", size: 32 },
  "P-384": { ssh: "ecdsa-sha2-nistp384", name: "nistp384", hash: "sha384", size: 48 },
  "P-521": { ssh: "ecdsa-sha2-nistp521", name: "nistp521", hash: "sha512", size: 66 },
};
const CURVE_BY_SSH = Object.fromEntries(Object.entries(CURVES).map(([crv, c]) => [c.name, crv]));

/** The SSH public key blob for a key object (Ed25519, RSA or ECDSA P-256/384/521). */
export function publicBlobOf(key: KeyObject): { type: SshKeyType; blob: Buffer } {
  const jwk = (key.type === "private" ? createPublicKey(key) : key).export({ format: "jwk" });
  if (jwk.kty === "OKP" && jwk.crv === "Ed25519") return { type: "ssh-ed25519", blob: Buffer.concat([sshString("ssh-ed25519"), sshString(fromB64u(jwk.x!))]) };
  if (jwk.kty === "RSA") return { type: "ssh-rsa", blob: Buffer.concat([sshString("ssh-rsa"), mpint(fromB64u(jwk.e!)), mpint(fromB64u(jwk.n!))]) };
  if (jwk.kty === "EC" && jwk.crv && CURVES[jwk.crv]) {
    const c = CURVES[jwk.crv];
    const point = Buffer.concat([Buffer.from([4]), fromB64u(jwk.x!), fromB64u(jwk.y!)]);
    return { type: c.ssh, blob: Buffer.concat([sshString(c.ssh), sshString(c.name), sshString(point)]) };
  }
  throw new SshKeyError(t("This kind of SSH key isn't supported (use Ed25519, RSA or ECDSA)."));
}

const pad = (b: Buffer, n: number) => (b.length >= n ? b.subarray(b.length - n) : Buffer.concat([Buffer.alloc(n - b.length), b]));
const unsigned = (b: Buffer) => {
  let i = 0;
  while (i < b.length - 1 && b[i] === 0) i++;
  return b.subarray(i);
};

/** Reads the private key in an OpenSSH "openssh-key-v1" container (unencrypted). */
function parseOpenSsh(text: string): SshPrivateKey {
  const m = text.match(/-----BEGIN OPENSSH PRIVATE KEY-----([\s\S]+?)-----END OPENSSH PRIVATE KEY-----/);
  if (!m) throw new SshKeyError(t("Not an OpenSSH private key"));
  const raw = Buffer.from(m[1].replace(/\s+/g, ""), "base64");
  const MAGIC = "openssh-key-v1\0";
  if (raw.subarray(0, MAGIC.length).toString("latin1") !== MAGIC) throw new SshKeyError(t("Not an OpenSSH private key"));
  const r = new SshReader(raw.subarray(MAGIC.length));
  const cipher = r.str();
  r.str(); // kdf
  r.bytes(); // kdf options
  if (cipher !== "none") throw new SshKeyError(t("This SSH key is protected with a passphrase. Save it without a passphrase in OpenPassword (the vault encrypts it)."));
  if (r.u32() !== 1) throw new SshKeyError(t("Only one key per file is supported"));
  r.bytes(); // public blob (recomputed below)
  const p = new SshReader(r.bytes());
  if (p.u32() !== p.u32()) throw new SshKeyError(t("Damaged SSH key"));
  const type = p.str();
  let key: KeyObject;
  if (type === "ssh-ed25519") {
    const pub = p.bytes();
    const priv = p.bytes(); // seed ‖ public
    key = createPrivateKey({ key: { kty: "OKP", crv: "Ed25519", x: b64u(pub), d: b64u(priv.subarray(0, 32)) }, format: "jwk" });
  } else if (type === "ssh-rsa") {
    const n = unsigned(p.bytes());
    const e = unsigned(p.bytes());
    const d = unsigned(p.bytes());
    const iqmp = unsigned(p.bytes());
    const pp = unsigned(p.bytes());
    const q = unsigned(p.bytes());
    const big = (b: Buffer) => BigInt(`0x${b.toString("hex") || "0"}`);
    const toBuf = (v: bigint) => {
      let h = v.toString(16);
      if (h.length % 2) h = `0${h}`;
      return Buffer.from(h, "hex");
    };
    const dp = toBuf(big(d) % (big(pp) - 1n));
    const dq = toBuf(big(d) % (big(q) - 1n));
    key = createPrivateKey({ key: { kty: "RSA", n: b64u(n), e: b64u(e), d: b64u(d), p: b64u(pp), q: b64u(q), dp: b64u(dp), dq: b64u(dq), qi: b64u(iqmp) }, format: "jwk" });
  } else if (type.startsWith("ecdsa-sha2-")) {
    const crv = CURVE_BY_SSH[p.str()];
    if (!crv) throw new SshKeyError(t("Unsupported ECDSA curve"));
    const size = CURVES[crv].size;
    const point = p.bytes();
    const d = pad(unsigned(p.bytes()), size);
    key = createPrivateKey({ key: { kty: "EC", crv, x: b64u(point.subarray(1, 1 + size)), y: b64u(point.subarray(1 + size)), d: b64u(d) }, format: "jwk" });
  } else {
    throw new SshKeyError(t("SSH keys of type {type} aren't supported (use Ed25519, RSA or ECDSA).", { type }));
  }
  const comment = p.left >= 4 ? p.str() : "";
  const pub = publicBlobOf(key);
  return { type: pub.type, publicBlob: pub.blob, comment, key };
}

/** Reads a private key as saved in an SSH Key item. Throws SshKeyError with a friendly message. */
export function parsePrivateKey(text: string): SshPrivateKey {
  if (text.includes("BEGIN OPENSSH PRIVATE KEY")) return parseOpenSsh(text);
  if (/BEGIN (RSA |EC )?PRIVATE KEY/.test(text)) {
    if (/ENCRYPTED/.test(text)) throw new SshKeyError(t("This SSH key is protected with a passphrase."));
    let key: KeyObject;
    try {
      key = createPrivateKey({ key: text, format: "pem" });
    } catch {
      throw new SshKeyError(t("Couldn't read this private key."));
    }
    const pub = publicBlobOf(key);
    return { type: pub.type, publicBlob: pub.blob, comment: "", key };
  }
  throw new SshKeyError(t("Not a private key."));
}

export const publicKeyLine = (blob: Buffer, comment = "") => `${new SshReader(blob).str()} ${blob.toString("base64")}${comment ? ` ${comment}` : ""}`;
export const fingerprint = (blob: Buffer) => `SHA256:${createHash("sha256").update(blob).digest("base64").replace(/=+$/, "")}`;

/** "ssh-ed25519 AAAA… comment" → the key blob, or null. */
export function blobFromPublicKeyLine(line: string): Buffer | null {
  const m = line.trim().match(/^(ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp(?:256|384|521))\s+([A-Za-z0-9+/=]+)/);
  if (!m) return null;
  const blob = Buffer.from(m[2], "base64");
  try {
    return new SshReader(blob).str() === m[1] ? blob : null;
  } catch {
    return null;
  }
}

export const SSH_AGENT_RSA_SHA2_256 = 2;
export const SSH_AGENT_RSA_SHA2_512 = 4;

/** An agent signature: string algorithm ‖ string signature. */
export function agentSign(k: SshPrivateKey, data: Buffer, flags: number): Buffer {
  if (k.type === "ssh-ed25519") return Buffer.concat([sshString("ssh-ed25519"), sshString(cryptoSign(null, data, k.key))]);
  if (k.type === "ssh-rsa") {
    const [alg, hash] = flags & SSH_AGENT_RSA_SHA2_512 ? ["rsa-sha2-512", "sha512"] : flags & SSH_AGENT_RSA_SHA2_256 ? ["rsa-sha2-256", "sha256"] : ["ssh-rsa", "sha1"];
    return Buffer.concat([sshString(alg), sshString(cryptoSign(hash, data, k.key))]);
  }
  const c = Object.values(CURVES).find((x) => x.ssh === k.type)!;
  const sig = cryptoSign(c.hash, data, { key: k.key, dsaEncoding: "ieee-p1363" });
  const r = sig.subarray(0, c.size);
  const s = sig.subarray(c.size);
  return Buffer.concat([sshString(k.type), sshString(Buffer.concat([mpint(r), mpint(s)]))]);
}

// ── agent protocol ─────────────────────────────────────

export const AGENT = {
  FAILURE: 5,
  SUCCESS: 6,
  REQUEST_IDENTITIES: 11,
  IDENTITIES_ANSWER: 12,
  SIGN_REQUEST: 13,
  SIGN_RESPONSE: 14,
  EXTENSION: 27,
} as const;

export const frame = (type: number, body: Buffer = Buffer.alloc(0)) => Buffer.concat([u32(body.length + 1), Buffer.from([type]), body]);

/** Splits complete messages off a connection's buffer. */
export function takeMessages(buf: Buffer, max = 256 * 1024): { messages: { type: number; body: Buffer }[]; rest: Buffer } {
  const messages: { type: number; body: Buffer }[] = [];
  let o = 0;
  while (buf.length - o >= 4) {
    const n = buf.readUInt32BE(o);
    if (n === 0 || n > max) throw new Error("bad agent message length");
    if (buf.length - o - 4 < n) break;
    messages.push({ type: buf[o + 4], body: buf.subarray(o + 5, o + 4 + n) });
    o += 4 + n;
  }
  return { messages, rest: buf.subarray(o) };
}

export function identitiesAnswer(keys: { blob: Buffer; comment: string }[]): Buffer {
  return frame(AGENT.IDENTITIES_ANSWER, Buffer.concat([u32(keys.length), ...keys.flatMap((k) => [sshString(k.blob), sshString(k.comment)])]));
}

export function parseSignRequest(body: Buffer): { blob: Buffer; data: Buffer; flags: number } {
  const r = new SshReader(body);
  return { blob: Buffer.from(r.bytes()), data: Buffer.from(r.bytes()), flags: r.left >= 4 ? r.u32() : 0 };
}

/** What a signature request is for, to tell the person ("Git commit signing", "SSH login as git"…). */
export function describeSignData(data: Buffer): string {
  if (data.subarray(0, 6).toString("latin1") === "SSHSIG") {
    try {
      const r = new SshReader(data.subarray(6));
      const ns = r.str();
      return ns === "git" ? t("sign a Git commit or tag") : t("sign data ({namespace})", { namespace: ns });
    } catch {
      return t("sign data");
    }
  }
  try {
    // SSH user authentication: string session id, byte 50, string user, string service, string "publickey"…
    const r = new SshReader(data);
    r.bytes();
    if (r.u8() === 50) {
      const user = r.str();
      return t("sign in to an SSH server as “{user}”", { user });
    }
  } catch {
    /* other */
  }
  return t("sign in to an SSH server");
}
