/**
 * Private keys lying in ~/.ssh: which ones have no passphrase, are of a weak kind, can be read by others, or are in the
 * vault already. Only looks, never changes a file. Node only (no Electron), unit-tested.
 *
 * Files are opened without following symlinks, and only regular files of this user up to 64 KB are read, so a link or
 * a pipe planted there can't make the app read (or wait for) something else.
 */
import { closeSync, constants, fstatSync, lstatSync, openSync, readFileSync, readdirSync, realpathSync, type Stats } from "node:fs";
import path from "node:path";
import { inspectSshKey } from "@openpassword/core/ssh";
import { blobFromPublicKeyLine, fingerprint } from "./ssh-keys.ts";

const MAX_BYTES = 64 * 1024;
const MAX_ENTRIES = 2000;
const MAX_DEPTH = 2;
const PRIVATE_KEY = /-----BEGIN (?:(?:OPENSSH|RSA|EC|DSA|ENCRYPTED) )?PRIVATE KEY-----/;

export interface DiskKey {
  path: string;
  /** relative to the folder */
  name: string;
  /** "Ed25519", "RSA 2048-bit", … */
  keyType: string;
  /** null when only the private half could say it and it's encrypted */
  fingerprint: string | null;
  comment: string;
  encrypted: boolean;
  /** "weak": DSA, or RSA under 2048 bits; "short": RSA under 3072 bits */
  weak: "weak" | "short" | null;
  /** others can read or change the file */
  loose: boolean;
}

export interface DiskScan {
  folder: string;
  exists: boolean;
  keys: DiskKey[];
  /** links to files elsewhere, which aren't followed */
  links: string[];
  /** more files than are looked at */
  truncated: boolean;
}

const currentUid = () => (process.platform === "win32" ? null : (process.getuid?.() ?? null));

/** The text of a regular file of this user, or null. */
export function readOwnFile(file: string, uid: number | null = currentUid()): { text: string; stat: Stats } | null {
  let fd: number | null = null;
  try {
    if (!lstatSync(file).isFile()) return null; // Windows has no O_NOFOLLOW
    fd = openSync(file, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0) | (constants.O_NONBLOCK ?? 0));
    const stat = fstatSync(fd);
    if (!stat.isFile() || stat.size > MAX_BYTES || (uid !== null && stat.uid !== uid)) return null;
    return { text: readFileSync(fd, "utf8"), stat };
  } catch {
    return null;
  } finally {
    if (fd !== null) closeSync(fd);
  }
}

function weakness(keyType: string): DiskKey["weak"] {
  if (/^DSA/.test(keyType)) return "weak";
  const bits = /^RSA (\d+)-bit$/.exec(keyType)?.[1];
  return !bits ? null : Number(bits) < 2048 ? "weak" : Number(bits) < 3072 ? "short" : null;
}

/** What one file holds; null when it isn't a private key. */
export async function readDiskKey(file: string, folder: string, uid: number | null = currentUid()): Promise<{ key: DiskKey; text: string } | null> {
  const f = readOwnFile(file, uid);
  if (!f || !PRIVATE_KEY.test(f.text)) return null;
  const info = await inspectSshKey(f.text);
  if (!info) return null;
  // the public key file next to it has the comment, and the type of a key whose passphrase hides everything
  const pub = readOwnFile(`${file}.pub`, uid)?.text.trim() ?? "";
  const pubBlob = blobFromPublicKeyLine(pub);
  const own = blobFromPublicKeyLine(info.publicKey);
  const sameKey = !!pubBlob && (!own || own.equals(pubBlob));
  const blob = own ?? pubBlob;
  let { keyType } = info;
  if (!info.publicKey && pubBlob) keyType = typeOfBlob(pub, pubBlob);
  const comment = sameKey ? pub.split(/\s+/).slice(2).join(" ").replace(/[\p{Cc}\p{Cf}]/gu, "").slice(0, 200) : "";
  return {
    text: f.text,
    key: {
      path: file,
      name: path.relative(folder, file),
      keyType,
      fingerprint: blob ? fingerprint(blob) : info.fingerprint || null,
      comment,
      encrypted: info.encrypted,
      weak: weakness(keyType),
      loose: uid !== null && (f.stat.mode & 0o077) !== 0,
    },
  };
}

function typeOfBlob(line: string, blob: Buffer): string {
  const type = line.split(/\s+/)[0];
  if (type === "ssh-ed25519") return "Ed25519";
  if (type !== "ssh-rsa") return `ECDSA ${type.replace("ecdsa-sha2-nistp", "P-")}`;
  let at = 4 + blob.readUInt32BE(0); // past the type
  at += 4 + blob.readUInt32BE(at); // and e
  const n = BigInt(`0x${blob.subarray(at + 4).toString("hex") || "0"}`);
  return `RSA ${n.toString(2).length}-bit`;
}

/** Looks through the folder and two levels below it. The folder itself may be a link (dotfiles) if it's this user's. */
export async function scanSshFolder(folder: string, uid: number | null = currentUid()): Promise<DiskScan> {
  const scan: DiskScan = { folder, exists: false, keys: [], links: [], truncated: false };
  let root: string;
  try {
    root = realpathSync(folder);
    const st = lstatSync(root);
    if (!st.isDirectory() || (uid !== null && st.uid !== uid)) return scan;
  } catch {
    return scan;
  }
  scan.exists = true;
  let seen = 0;
  const walk = async (dir: string, depth: number): Promise<void> => {
    let entries;
    try {
      entries = readdirSync(dir, { withFileTypes: true }).sort((a, b) => (a.name < b.name ? -1 : 1));
    } catch {
      return;
    }
    for (const e of entries) {
      if (++seen > MAX_ENTRIES) return void (scan.truncated = true);
      const p = path.join(dir, e.name);
      if (e.isSymbolicLink()) scan.links.push(path.relative(root, p));
      else if (e.isDirectory() && depth < MAX_DEPTH) await walk(p, depth + 1);
      else if (e.isFile() && !/\.pub$|^(known_hosts|authorized_keys|config)/.test(e.name)) {
        const k = await readDiskKey(p, root, uid);
        if (k) scan.keys.push(k.key);
      }
    }
  };
  await walk(root, 0);
  return scan;
}
