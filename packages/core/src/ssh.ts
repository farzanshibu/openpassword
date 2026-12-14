import { concatBytes, fromB64, fromUtf8, toB64, utf8 } from "./encoding.ts";
import { randomBytes } from "./crypto.ts";

const u32 = (n: number) => new Uint8Array([(n >>> 24) & 255, (n >>> 16) & 255, (n >>> 8) & 255, n & 255]);
const sshString = (b: Uint8Array) => concatBytes(u32(b.length), b);

class Reader {
  o = 0;
  b: Uint8Array;
  constructor(b: Uint8Array) {
    this.b = b;
  }
  u32() {
    const v = ((this.b[this.o] << 24) | (this.b[this.o + 1] << 16) | (this.b[this.o + 2] << 8) | this.b[this.o + 3]) >>> 0;
    this.o += 4;
    return v;
  }
  bytes() {
    const n = this.u32();
    const v = this.b.slice(this.o, this.o + n);
    this.o += n;
    return v;
  }
  str() {
    return fromUtf8(this.bytes());
  }
}

export interface SshKeyInfo {
  keyType: string; // e.g. "Ed25519", "RSA 4096-bit"
  publicKey: string; // OpenSSH authorized_keys line
  fingerprint: string; // SHA256:...
  encrypted: boolean;
}

const MAGIC = "openssh-key-v1\0";

function wrapPem(label: string, body: Uint8Array): string {
  const b64 = toB64(body).replace(/(.{70})/g, "$1\n").trim();
  return `-----BEGIN ${label}-----\n${b64}\n-----END ${label}-----\n`;
}

async function fingerprint(blob: Uint8Array<ArrayBuffer>): Promise<string> {
  const d = new Uint8Array(await crypto.subtle.digest("SHA-256", blob));
  return "SHA256:" + toB64(d).replace(/=+$/, "");
}

/** Generate a new Ed25519 key in OpenSSH format. Requires WebCrypto Ed25519 support. */
export async function generateEd25519(comment = ""): Promise<{ privateKey: string; info: SshKeyInfo }> {
  const pair = (await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"])) as CryptoKeyPair;
  const pub = new Uint8Array(await crypto.subtle.exportKey("raw", pair.publicKey));
  const pkcs8 = new Uint8Array(await crypto.subtle.exportKey("pkcs8", pair.privateKey));
  const seed = pkcs8.slice(pkcs8.length - 32);
  const keyType = utf8("ssh-ed25519");
  const pubBlob = concatBytes(sshString(keyType), sshString(pub));
  const check = randomBytes(4);
  let priv = concatBytes(check, check, sshString(keyType), sshString(pub), sshString(concatBytes(seed, pub)), sshString(utf8(comment)));
  const pad: number[] = [];
  for (let i = 1; (priv.length + pad.length) % 8 !== 0; i++) pad.push(i);
  priv = concatBytes(priv, new Uint8Array(pad));
  const body = concatBytes(
    utf8(MAGIC),
    sshString(utf8("none")),
    sshString(utf8("none")),
    sshString(new Uint8Array(0)),
    u32(1),
    sshString(pubBlob),
    sshString(priv),
  );
  return {
    privateKey: wrapPem("OPENSSH PRIVATE KEY", body),
    info: {
      keyType: "Ed25519",
      publicKey: `ssh-ed25519 ${toB64(pubBlob)}${comment ? " " + comment : ""}`,
      fingerprint: await fingerprint(pubBlob),
      encrypted: false,
    },
  };
}

/** Read the public half of an OpenSSH private key (works for encrypted keys too). */
export async function inspectSshKey(text: string): Promise<SshKeyInfo | null> {
  const m = text.match(/-----BEGIN OPENSSH PRIVATE KEY-----([\s\S]+?)-----END OPENSSH PRIVATE KEY-----/);
  if (!m) {
    if (/BEGIN (RSA|EC|DSA)? ?PRIVATE KEY/.test(text)) {
      const t = text.match(/BEGIN (RSA|EC|DSA)/)?.[1] ?? "PKCS#8";
      return { keyType: t, publicKey: "", fingerprint: "", encrypted: /ENCRYPTED/.test(text) };
    }
    return null;
  }
  try {
    const bytes = fromB64(m[1]);
    if (fromUtf8(bytes.slice(0, MAGIC.length)) !== MAGIC) return null;
    const r = new Reader(bytes.slice(MAGIC.length));
    const cipher = r.str();
    r.str(); // kdf
    r.bytes(); // kdf options
    r.u32(); // number of keys
    const pubBlob = r.bytes();
    const pr = new Reader(pubBlob);
    const type = pr.str();
    let keyType = type;
    if (type === "ssh-ed25519") keyType = "Ed25519";
    else if (type === "ssh-rsa") {
      pr.bytes(); // e
      const n = pr.bytes();
      const bits = (n[0] === 0 ? n.length - 1 : n.length) * 8;
      keyType = `RSA ${bits}-bit`;
    } else if (type.startsWith("ecdsa-sha2-")) keyType = `ECDSA ${type.replace("ecdsa-sha2-nistp", "P-")}`;
    return {
      keyType,
      publicKey: `${type} ${toB64(pubBlob)}`,
      fingerprint: await fingerprint(pubBlob),
      encrypted: cipher !== "none",
    };
  } catch {
    return null;
  }
}
