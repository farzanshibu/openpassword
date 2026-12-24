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

/** "RSA 3072-bit", "ECDSA P-256", … for a public key blob */
function keyTypeOf(blob: Uint8Array): string {
  const pr = new Reader(blob);
  const type = pr.str();
  if (type === "ssh-ed25519") return "Ed25519";
  if (type === "ssh-rsa") {
    pr.bytes(); // e
    return `RSA ${bitLength(pr.bytes())}-bit`;
  }
  if (type === "ssh-dss") return `DSA ${bitLength(pr.bytes())}-bit`;
  if (type.startsWith("ecdsa-sha2-")) return `ECDSA ${type.replace("ecdsa-sha2-nistp", "P-")}`;
  return type;
}

async function infoOf(blob: Uint8Array, encrypted: boolean): Promise<SshKeyInfo> {
  const b = concatBytes(blob);
  return { keyType: keyTypeOf(b), publicKey: `${new Reader(b).str()} ${toB64(b)}`, fingerprint: await fingerprint(b), encrypted };
}

/** What a private key is and its public half (OpenSSH format, also with a passphrase; PKCS#1, SEC1 and PKCS#8 PEM without one). */
export async function inspectSshKey(text: string): Promise<SshKeyInfo | null> {
  const m = text.match(OPENSSH_RE);
  if (!m) {
    const pem = /-----BEGIN (?:(RSA|EC|DSA|ENCRYPTED) )?PRIVATE KEY-----/.exec(text);
    if (!pem) return null;
    const encrypted = pem[1] === "ENCRYPTED" || /Proc-Type: 4,ENCRYPTED/.test(text);
    const label = pem[1] && pem[1] !== "ENCRYPTED" ? pem[1] : "PKCS#8";
    if (!encrypted) {
      try {
        const dsa = pem[1] === "DSA" ? dsaBlob(text) : null;
        return await infoOf(dsa ?? publicBlob(await parsePem(text)), false);
      } catch {
        /* a key type or curve that isn't known here */
      }
    }
    return { keyType: label, publicKey: "", fingerprint: "", encrypted };
  }
  try {
    const { cipher, blob } = openSshContainer(m[1]);
    return await infoOf(blob, cipher !== "none");
  } catch {
    return null;
  }
}

// ───────────────────────────── converting between formats ─────────────────────────────

const OPENSSH_RE = /-----BEGIN OPENSSH PRIVATE KEY-----([\s\S]+?)-----END OPENSSH PRIVATE KEY-----/;

/** big-endian numbers without leading zeros */
type KeyParts =
  | { kind: "ed25519"; seed: Uint8Array; pub: Uint8Array }
  | { kind: "rsa"; n: Uint8Array; e: Uint8Array; d: Uint8Array; p: Uint8Array; q: Uint8Array; dp: Uint8Array; dq: Uint8Array; qi: Uint8Array }
  | { kind: "ecdsa"; curve: Curve; d: Uint8Array; point: Uint8Array };

const CURVES = {
  "P-256": { ssh: "nistp256", size: 32, oid: [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07] },
  "P-384": { ssh: "nistp384", size: 48, oid: [0x2b, 0x81, 0x04, 0x00, 0x22] },
  "P-521": { ssh: "nistp521", size: 66, oid: [0x2b, 0x81, 0x04, 0x00, 0x23] },
} as const;
type Curve = keyof typeof CURVES;
const OID = {
  ed25519: [0x2b, 0x65, 0x70],
  rsa: [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01],
  ec: [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01],
};
const sameBytes = (a: ArrayLike<number>, b: ArrayLike<number>) => a.length === b.length && Array.prototype.every.call(a, (x: number, i: number) => x === b[i]);

const trim0 = (b: Uint8Array) => {
  let i = 0;
  while (i < b.length - 1 && b[i] === 0) i++;
  return b.subarray(i);
};
function bitLength(b: Uint8Array): number {
  const v = trim0(b);
  return v.length ? (v.length - 1) * 8 + (32 - Math.clz32(v[0])) : 0;
}
const leftPad = (b: Uint8Array, n: number) => {
  const v = trim0(b);
  if (v.length > n) throw new Error("number too large");
  return concatBytes(new Uint8Array(n - v.length), v);
};
const positive = (b: Uint8Array) => {
  const v = trim0(b);
  return v[0] & 0x80 ? concatBytes(new Uint8Array([0]), v) : v;
};
const mpint = (b: Uint8Array) => {
  const v = trim0(b);
  return sshString(v.length === 1 && v[0] === 0 ? new Uint8Array(0) : positive(v));
};
const toBig = (b: Uint8Array) => b.reduce((n, x) => (n << 8n) | BigInt(x), 0n);
const fromBig = (n: bigint) => {
  const h = n.toString(16);
  return new Uint8Array((h.length % 2 ? `0${h}` : h).match(/../g)!.map((x) => parseInt(x, 16)));
};

function der(tag: number, ...body: Uint8Array[]) {
  const b = concatBytes(...body);
  const len = b.length < 0x80 ? [b.length] : b.length < 0x100 ? [0x81, b.length] : [0x82, b.length >> 8, b.length & 255];
  return concatBytes(new Uint8Array([tag, ...len]), b);
}
const derInt = (b: Uint8Array) => der(2, positive(b));
const derOid = (o: readonly number[]) => der(6, new Uint8Array(o));

/** The values directly inside a DER SEQUENCE. */
function derItems(bytes: Uint8Array): { tag: number; body: Uint8Array }[] {
  const read = (o: number) => {
    const tag = bytes[o];
    let len = bytes[o + 1];
    let at = o + 2;
    if (len & 0x80) {
      const k = len & 0x7f;
      if (k < 1 || k > 3) throw new Error("bad DER");
      len = 0;
      for (let i = 0; i < k; i++) len = len * 256 + bytes[at++];
    }
    if (!(at + len <= bytes.length)) throw new Error("bad DER");
    return { tag, start: at, end: at + len };
  };
  const seq = read(0);
  if (seq.tag !== 0x30) throw new Error("bad DER");
  const out: { tag: number; body: Uint8Array }[] = [];
  for (let o = seq.start; o < seq.end; ) {
    const v = read(o);
    if (v.end > seq.end) throw new Error("bad DER");
    out.push({ tag: v.tag, body: bytes.subarray(v.start, v.end) });
    o = v.end;
  }
  return out;
}

function pemBody(text: string): Uint8Array {
  const m = /-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----([\s\S]+?)-----END/.exec(text);
  if (!m) throw new Error("not a PEM key");
  return fromB64(m[1].replace(/\s+/g, ""));
}

function rsaParts(pkcs1: Uint8Array): KeyParts {
  const [, n, e, d, p, q, dp, dq, qi] = derItems(pkcs1).map((x) => trim0(x.body));
  if (!qi?.length) throw new Error("bad RSA key");
  return { kind: "rsa", n, e, d, p, q, dp, dq, qi };
}

async function ecParts(sec1: Uint8Array, curve: Curve | null): Promise<KeyParts> {
  const items = derItems(sec1);
  const oid = items.find((x) => x.tag === 0xa0)?.body.subarray(2);
  const crv = curve ?? (Object.keys(CURVES) as Curve[]).find((c) => oid && sameBytes(oid, CURVES[c].oid));
  if (!crv || items[1]?.tag !== 4) throw new Error("unknown curve");
  const { size } = CURVES[crv];
  const d = leftPad(items[1].body, size);
  // [1] BIT STRING, uncompressed point; it's optional
  const given = items.find((x) => x.tag === 0xa1)?.body.subarray(-(1 + 2 * size));
  if (given?.length === 1 + 2 * size && given[0] === 4) return { kind: "ecdsa", curve: crv, d, point: given };
  const bare = der(0x30, der(2, new Uint8Array([0])), der(0x30, derOid(OID.ec), derOid(CURVES[crv].oid)), der(4, der(0x30, der(2, new Uint8Array([1])), der(4, d))));
  const key = await crypto.subtle.importKey("pkcs8", bare, { name: "ECDSA", namedCurve: crv }, true, ["sign"]);
  const jwk = await crypto.subtle.exportKey("jwk", key);
  return { kind: "ecdsa", curve: crv, d, point: concatBytes(new Uint8Array([4]), fromB64(jwk.x!), fromB64(jwk.y!)) };
}

/** PKCS#1, SEC1 or PKCS#8 without a passphrase. */
async function parsePem(text: string): Promise<KeyParts> {
  const body = pemBody(text);
  if (/BEGIN RSA PRIVATE KEY/.test(text)) return rsaParts(body);
  if (/BEGIN EC PRIVATE KEY/.test(text)) return ecParts(body, null);
  const [, alg, key] = derItems(body);
  const [oid, params] = derItems(der(0x30, alg.body));
  if (sameBytes(oid.body, OID.rsa)) return rsaParts(key.body);
  if (sameBytes(oid.body, OID.ec)) return ecParts(key.body, (Object.keys(CURVES) as Curve[]).find((c) => sameBytes(params.body, CURVES[c].oid)) ?? null);
  if (sameBytes(oid.body, OID.ed25519) && key.body.length === 34) {
    const seed = key.body.subarray(2);
    const jwk = await crypto.subtle.exportKey("jwk", await crypto.subtle.importKey("pkcs8", ed25519Pkcs8(seed), { name: "Ed25519" }, true, ["sign"]));
    return { kind: "ed25519", seed, pub: fromB64(jwk.x!) };
  }
  throw new Error("unknown key type");
}

function openSshContainer(b64: string) {
  const bytes = fromB64(b64.replace(/\s+/g, ""));
  if (fromUtf8(bytes.slice(0, MAGIC.length)) !== MAGIC) throw new Error("bad OpenSSH key");
  const r = new Reader(bytes.slice(MAGIC.length));
  const cipher = r.str();
  r.str(); // kdf
  r.bytes(); // kdf options
  r.u32(); // number of keys
  return { cipher, blob: r.bytes(), secret: r.bytes() };
}

function parseOpenSsh(text: string): KeyParts {
  const { cipher, secret } = openSshContainer(OPENSSH_RE.exec(text)![1]);
  if (cipher !== "none") throw new Error("encrypted");
  const r = new Reader(secret);
  if (r.u32() !== r.u32()) throw new Error("damaged key");
  const type = r.str();
  if (type === "ssh-ed25519") {
    const pub = r.bytes();
    return { kind: "ed25519", pub, seed: r.bytes().subarray(0, 32) };
  }
  if (type === "ssh-rsa") {
    const [n, e, d, qi, p, q] = [r.bytes(), r.bytes(), r.bytes(), r.bytes(), r.bytes(), r.bytes()].map(trim0);
    const rest = (prime: Uint8Array) => fromBig(toBig(d) % (toBig(prime) - 1n));
    return { kind: "rsa", n, e, d, p, q, dp: rest(p), dq: rest(q), qi };
  }
  const curve = (Object.keys(CURVES) as Curve[]).find((c) => type === `ecdsa-sha2-${CURVES[c].ssh}`);
  if (!curve) throw new Error("unknown key type");
  r.bytes(); // curve name
  const point = r.bytes();
  return { kind: "ecdsa", curve, point, d: leftPad(r.bytes(), CURVES[curve].size) };
}

const ecType = (c: Curve) => `ecdsa-sha2-${CURVES[c].ssh}`;

function publicBlob(k: KeyParts): Uint8Array {
  if (k.kind === "ed25519") return concatBytes(sshString(utf8("ssh-ed25519")), sshString(k.pub));
  if (k.kind === "rsa") return concatBytes(sshString(utf8("ssh-rsa")), mpint(k.e), mpint(k.n));
  return concatBytes(sshString(utf8(ecType(k.curve))), sshString(utf8(CURVES[k.curve].ssh)), sshString(k.point));
}

function dsaBlob(text: string): Uint8Array {
  const [, p, q, g, y] = derItems(pemBody(text)).map((x) => x.body);
  return concatBytes(sshString(utf8("ssh-dss")), mpint(p), mpint(q), mpint(g), mpint(y));
}

const ed25519Pkcs8 = (seed: Uint8Array) => der(0x30, der(2, new Uint8Array([0])), der(0x30, derOid(OID.ed25519)), der(4, der(4, seed)));

function toPkcs8(k: KeyParts): Uint8Array {
  const zero = der(2, new Uint8Array([0]));
  if (k.kind === "ed25519") return ed25519Pkcs8(k.seed);
  if (k.kind === "rsa") return der(0x30, zero, der(0x30, derOid(OID.rsa), der(5)), der(4, der(0x30, zero, ...[k.n, k.e, k.d, k.p, k.q, k.dp, k.dq, k.qi].map(derInt))));
  const sec1 = der(0x30, der(2, new Uint8Array([1])), der(4, k.d), der(0xa1, der(3, new Uint8Array([0]), k.point)));
  return der(0x30, zero, der(0x30, derOid(OID.ec), derOid(CURVES[k.curve].oid)), der(4, sec1));
}

/**
 * The same key always gives the same text: the container's check number (only there to notice a wrong passphrase, and
 * there is none) comes from the public key instead of being random.
 */
async function toOpenSsh(k: KeyParts): Promise<string> {
  const blob = concatBytes(publicBlob(k));
  const check = new Uint8Array(await crypto.subtle.digest("SHA-256", blob)).subarray(0, 4);
  const secret =
    k.kind === "ed25519"
      ? [sshString(utf8("ssh-ed25519")), sshString(k.pub), sshString(concatBytes(k.seed, k.pub))]
      : k.kind === "rsa"
        ? [sshString(utf8("ssh-rsa")), ...[k.n, k.e, k.d, k.qi, k.p, k.q].map(mpint)]
        : [sshString(utf8(ecType(k.curve))), sshString(utf8(CURVES[k.curve].ssh)), sshString(k.point), mpint(k.d)];
  let priv = concatBytes(check, check, ...secret, sshString(new Uint8Array(0)));
  priv = concatBytes(priv, new Uint8Array((8 - (priv.length % 8)) % 8).map((_, i) => i + 1));
  const none = sshString(utf8("none"));
  return wrapPem("OPENSSH PRIVATE KEY", concatBytes(utf8(MAGIC), none, none, sshString(new Uint8Array(0)), u32(1), sshString(blob), sshString(priv)));
}

export type SshKeyFormat = "openssh" | "pkcs8";
export const SSH_KEY_FORMATS: readonly SshKeyFormat[] = ["openssh", "pkcs8"];

/**
 * A private key (Ed25519, RSA, ECDSA) in another format; unchanged when it's already in that one. Rejects when it has a
 * passphrase or isn't a key type both formats know.
 */
export async function convertSshKey(text: string, format: SshKeyFormat): Promise<string> {
  const openSsh = OPENSSH_RE.test(text);
  if (openSsh ? format === "openssh" : format === "pkcs8" && /-----BEGIN PRIVATE KEY-----/.test(text)) return text;
  if ((await inspectSshKey(text))?.encrypted) throw new Error("This SSH key is protected with a passphrase, so its format can't be changed.");
  let k: KeyParts;
  try {
    k = openSsh ? parseOpenSsh(text) : await parsePem(text);
  } catch {
    throw new Error("This isn't an SSH key OpenPassword can convert (Ed25519, RSA or ECDSA).");
  }
  if (format === "openssh") return toOpenSsh(k);
  return `-----BEGIN PRIVATE KEY-----\n${toB64(toPkcs8(k)).replace(/(.{64})(?=.)/g, "$1\n")}\n-----END PRIVATE KEY-----\n`;
}

// ───────────────────────────── server addresses ─────────────────────────────

export interface SshAddress {
  user: string | null;
  /** a name, an IPv4 address, or an IPv6 address without brackets */
  host: string;
  port: number | null;
}

// Deliberately narrow: these end up as arguments of ssh and in its configuration, and items in a shared vault can be
// edited by others. No leading "-", no %, $, quotes, wildcards or white space.
const SSH_USER = /^[A-Za-z0-9_][A-Za-z0-9._-]{0,63}$/;
const SSH_HOST = /^(?=.{1,253}$)[A-Za-z0-9][A-Za-z0-9_-]{0,62}(?:\.[A-Za-z0-9_][A-Za-z0-9_-]{0,62})*$/;
const IPV6 = /^(?=.{2,39}$)(?=(?:[^:]*:){2,7}[^:]*$)[0-9A-Fa-f]{0,4}(?::[0-9A-Fa-f]{0,4})+$/;

export const isSshAddress = (a: SshAddress): boolean =>
  (a.user === null || SSH_USER.test(a.user)) && (SSH_HOST.test(a.host) || IPV6.test(a.host)) && (a.port === null || (Number.isInteger(a.port) && a.port >= 1 && a.port <= 65535));

/** "ssh://user@host:port"; null for anything else, including addresses with odd characters, a password or a path. */
export function parseSshAddress(url: string): SshAddress | null {
  const m = /^ssh:\/\/(?:([^@/]*)@)?(?:\[([^\]]*)\]|([^:/@[\]]*))(?::(\d{1,5}))?\/?$/i.exec(url.trim());
  if (!m) return null;
  if (m[2] !== undefined && !IPV6.test(m[2])) return null;
  const a: SshAddress = { user: m[1] ?? null, host: m[2] ?? m[3], port: m[4] ? Number(m[4]) : null };
  return isSshAddress(a) ? a : null;
}

export const formatSshAddress = (a: SshAddress): string => `ssh://${a.user ? `${a.user}@` : ""}${a.host.includes(":") ? `[${a.host}]` : a.host}${a.port ? `:${a.port}` : ""}`;

/** What people type for a server ("git@github.com", "db.example:2222"), as an ssh:// address; other text stays as it is. */
export function normalizeSshAddress(text: string): string {
  const s = text.trim();
  const a = parseSshAddress(/^[a-z][a-z0-9+.-]*:\/\//i.test(s) ? s : `ssh://${s}`);
  return a ? formatSshAddress(a) : s;
}
