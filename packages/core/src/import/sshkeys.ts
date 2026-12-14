/** SSH private keys between OpenSSH format (what OpenPassword stores) and PKCS#8 DER (what CXF carries). Ed25519 only. */
import { concatBytes, fromB64, fromUtf8, toB64, utf8 } from "../encoding.ts";

const ED25519_PKCS8_PREFIX = new Uint8Array([0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20]);
const MAGIC = "openssh-key-v1\0";
const u32 = (n: number) => new Uint8Array([(n >>> 24) & 255, (n >>> 16) & 255, (n >>> 8) & 255, n & 255]);
const sshString = (b: Uint8Array) => concatBytes(u32(b.length), b);

function reader(b: Uint8Array) {
  let o = 0;
  const r = {
    u32() {
      if (o + 4 > b.length) throw new Error("truncated");
      const v = ((b[o] << 24) | (b[o + 1] << 16) | (b[o + 2] << 8) | b[o + 3]) >>> 0;
      o += 4;
      return v;
    },
    bytes() {
      const n = r.u32();
      if (o + n > b.length) throw new Error("truncated");
      const v = b.slice(o, o + n);
      o += n;
      return v;
    },
    str: () => fromUtf8(r.bytes()),
  };
  return r;
}

const isEd25519Pkcs8 = (der: Uint8Array) => der.length === 48 && ED25519_PKCS8_PREFIX.every((x, i) => der[i] === x);

/** Unencrypted OpenSSH Ed25519 private key → PKCS#8 DER (+ comment). Null for other key types or encrypted keys. */
export function openSshEd25519ToPkcs8(text: string): { pkcs8: Uint8Array<ArrayBuffer>; comment: string } | null {
  const m = /-----BEGIN OPENSSH PRIVATE KEY-----([\s\S]+?)-----END OPENSSH PRIVATE KEY-----/.exec(text);
  if (!m) {
    const p = /-----BEGIN PRIVATE KEY-----([\s\S]+?)-----END PRIVATE KEY-----/.exec(text);
    if (p) {
      const der = fromB64(p[1]);
      return isEd25519Pkcs8(der) ? { pkcs8: der, comment: "" } : null;
    }
    return null;
  }
  try {
    const bytes = fromB64(m[1]);
    if (fromUtf8(bytes.slice(0, MAGIC.length)) !== MAGIC) return null;
    const r = reader(bytes.slice(MAGIC.length));
    if (r.str() !== "none") return null; // encrypted
    r.str();
    r.bytes();
    if (r.u32() !== 1) return null;
    r.bytes(); // public key blob
    const pr = reader(r.bytes());
    const c1 = pr.u32();
    const c2 = pr.u32();
    if (c1 !== c2 || pr.str() !== "ssh-ed25519") return null;
    pr.bytes(); // public key
    const sk = pr.bytes(); // seed ‖ public
    const comment = pr.str();
    if (sk.length !== 64) return null;
    return { pkcs8: concatBytes(ED25519_PKCS8_PREFIX, sk.slice(0, 32)), comment };
  } catch {
    return null;
  }
}

/** PKCS#8 Ed25519 private key → unencrypted OpenSSH private key. Null when it isn't Ed25519 or the platform lacks Ed25519. */
export async function ed25519Pkcs8ToOpenSsh(pkcs8: Uint8Array<ArrayBuffer>, comment = ""): Promise<string | null> {
  if (!isEd25519Pkcs8(pkcs8)) return null;
  try {
    const key = await globalThis.crypto.subtle.importKey("pkcs8", pkcs8, { name: "Ed25519" }, true, ["sign"]);
    const jwk = await globalThis.crypto.subtle.exportKey("jwk", key);
    if (!jwk.x) return null;
    const pub = fromB64(jwk.x);
    const seed = pkcs8.slice(16);
    const kt = utf8("ssh-ed25519");
    const pubBlob = concatBytes(sshString(kt), sshString(pub));
    // the "checkint" only detects a wrong passphrase on encrypted keys; derive it from the key so that the same
    // key always gives the same text (round trips through CXF don't look like a different key)
    const check = pub.slice(0, 4);
    let priv = concatBytes(check, check, sshString(kt), sshString(pub), sshString(concatBytes(seed, pub)), sshString(utf8(comment)));
    const pad: number[] = [];
    for (let i = 1; (priv.length + pad.length) % 8 !== 0; i++) pad.push(i);
    priv = concatBytes(priv, new Uint8Array(pad));
    const body = concatBytes(utf8(MAGIC), sshString(utf8("none")), sshString(utf8("none")), sshString(new Uint8Array(0)), u32(1), sshString(pubBlob), sshString(priv));
    return `-----BEGIN OPENSSH PRIVATE KEY-----\n${toB64(body).replace(/(.{70})/g, "$1\n").trim()}\n-----END OPENSSH PRIVATE KEY-----\n`;
  } catch {
    return null;
  }
}

export function pemOf(der: Uint8Array, label = "PRIVATE KEY"): string {
  return `-----BEGIN ${label}-----\n${toB64(der).replace(/(.{64})/g, "$1\n").trim()}\n-----END ${label}-----\n`;
}
