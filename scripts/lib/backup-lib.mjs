// Shared code for scripts/backup.mjs and scripts/restore.mjs.
//
// Plain Node ESM with no dependencies, so it runs both from a checkout (`npm run backup`) and inside
// the Docker image. Needs Node ≥ 22.13 (unflagged node:sqlite).
//
// Archive format: a POSIX ustar archive, gzip-compressed (`.tar.gz`, readable with `tar -xzf`):
//
//   openpassword.db     consistent snapshot of the database (VACUUM INTO, rollback-journal mode)
//   server.secret    per-installation secret that seals TOTP secrets / the SSO client secret
//   files/<id>       end-to-end encrypted attachments — from the data directory, or downloaded from the S3 bucket
//                    (ATTACHMENT_STORAGE=s3; left out with BACKUP_ATTACHMENTS=false, see the manifest)
//   manifest.json    written last: creation time, versions and a sha256 for every entry above
//
// With a passphrase the whole .tar.gz is encrypted (`.tar.gz.enc`): scrypt → AES-256-GCM, with the
// header authenticated as associated data. See encryptTransform() for the exact layout.

import crypto from "node:crypto";
import fs from "node:fs";
import fsp from "node:fs/promises";
import path from "node:path";
import { Readable } from "node:stream";
import { pipeline } from "node:stream/promises";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";
import zlib from "node:zlib";
import { createS3, s3ConfigFromEnv } from "./s3.mjs";

export const SCRIPTS_DIR = path.dirname(path.dirname(fileURLToPath(import.meta.url)));
export const REPO_ROOT = path.dirname(SCRIPTS_DIR);

export const DB_FILE = "openpassword.db";
export const SECRET_FILE = "server.secret";
export const FILES_DIR = "files";
export const MANIFEST_FILE = "manifest.json";
/** Written into the data directory after each backup; the server's /api/metrics reports the backup's age from it. */
export const DATA_STATUS_FILE = "backup-status.json";
export const ARCHIVE_RE = /^openpassword-backup-(\d{8}T\d{6}Z)(?:-\d+)?\.tar\.gz(?:\.enc)?$/;

// ───────────────────────────── logging / errors ─────────────────────────────

/** An expected failure: printed without a stack trace. */
export class UserError extends Error {}

export const log = (...a) => console.log(new Date().toISOString(), ...a);
export const warn = (...a) => console.warn(new Date().toISOString(), "WARNING:", ...a);

export function fmtBytes(n) {
  if (n < 1024) return `${n} B`;
  const u = ["KB", "MB", "GB", "TB"];
  let i = -1;
  do {
    n /= 1024;
    i++;
  } while (n >= 1024 && i < u.length - 1);
  return `${n.toFixed(n < 10 ? 1 : 0)} ${u[i]}`;
}

/** Runs a CLI entry point: UserErrors print their message, anything else its stack. */
export function main(fn) {
  fn().then(
    (code) => {
      if (typeof code === "number") process.exitCode = code;
    },
    (e) => {
      console.error(e instanceof UserError ? `Error: ${e.message}` : e);
      process.exitCode = 1;
    },
  );
}

// ───────────────────────────── configuration ─────────────────────────────

const resolveFromCwd = (p) => path.resolve(process.cwd(), p);

/** Data directory: --data-dir, then OPENPASSWORD_DATA_DIR (same variable as the app), then apps/web/.data. */
export function dataDirFrom(flag) {
  return resolveFromCwd(flag ?? process.env.OPENPASSWORD_DATA_DIR ?? path.join(REPO_ROOT, "apps/web/.data"));
}

/** Backup directory: --dir, then BACKUP_DIR, then ./backups in the repository. */
export function backupDirFrom(flag) {
  return resolveFromCwd(flag ?? process.env.BACKUP_DIR ?? path.join(REPO_ROOT, "backups"));
}

/** Passphrase from --passphrase-file, BACKUP_PASSPHRASE_FILE or BACKUP_PASSPHRASE (empty = none). */
export function passphraseFrom(fileFlag) {
  const file = fileFlag ?? process.env.BACKUP_PASSPHRASE_FILE;
  if (file) {
    const p = fs.readFileSync(resolveFromCwd(file), "utf8").replace(/\r?\n$/, "");
    if (!p) throw new UserError(`The passphrase file ${file} is empty.`);
    return p;
  }
  return process.env.BACKUP_PASSPHRASE || null;
}

/**
 * The S3 attachment storage of this installation, or null when attachments are files in the data directory.
 * `required`: the S3_* settings whatever ATTACHMENT_STORAGE says (the migration runs before the switch).
 */
export function s3FromEnv({ required = false } = {}) {
  try {
    const config = s3ConfigFromEnv(required ? { ...process.env, ATTACHMENT_STORAGE: "s3" } : process.env);
    return config && createS3(config);
  } catch (e) {
    throw new UserError(e.message);
  }
}

/**
 * App version and the database schema version this code base expects. Inside the Docker image these
 * come from scripts/build-info.json (generated at build time); in a checkout they're read from source.
 */
export function buildInfo({ fromSource = false } = {}) {
  if (!fromSource) {
    try {
      return JSON.parse(fs.readFileSync(path.join(SCRIPTS_DIR, "build-info.json"), "utf8"));
    } catch {
      /* not in the image: read the sources */
    }
  }
  let appVersion = null;
  let schemaVersion = null;
  let minSchemaVersion = null;
  try {
    appVersion = JSON.parse(fs.readFileSync(path.join(REPO_ROOT, "apps/web/package.json"), "utf8")).version ?? null;
  } catch {
    /* unknown */
  }
  try {
    // db.ts keeps these on one line each: `export const SCHEMA_VERSION = N;` and `…MIN_SCHEMA_VERSION = N;`
    const src = fs.readFileSync(path.join(REPO_ROOT, "apps/web/src/server/db.ts"), "utf8");
    const m = /const SCHEMA_VERSION\s*=\s*(\d+)/.exec(src);
    if (m) schemaVersion = Number(m[1]);
    const min = /const MIN_SCHEMA_VERSION\s*=\s*(\d+)/.exec(src);
    if (min) minSchemaVersion = Number(min[1]);
  } catch {
    /* unknown */
  }
  return { appVersion, schemaVersion, minSchemaVersion: minSchemaVersion ?? schemaVersion };
}

/**
 * Can this version of OpenPassword open a database with this schema? Older ones (down to minSchemaVersion) are
 * upgraded when it starts; newer ones never are.
 * @returns {{ ok: true, upgrade: boolean } | { ok: false, reason: string } | null} null when unknown
 */
export function schemaCompatibility(schemaVersion, info = buildInfo()) {
  const { schemaVersion: current, minSchemaVersion: min } = info;
  if (current == null) return null;
  if (schemaVersion > current) {
    return { ok: false, reason: `it was made by a newer OpenPassword (schema v${schemaVersion}; this version uses v${current}). Upgrade OpenPassword first.` };
  }
  if (schemaVersion < (min ?? current)) {
    return { ok: false, reason: `its database (schema v${schemaVersion}) is from an early development version that can't be upgraded (oldest supported: v${min}).` };
  }
  return { ok: true, upgrade: schemaVersion < current };
}

/** Records the outcome of a backup in the data directory (atomically), for the server's metrics. */
export function recordBackupInDataDir(dataDir, status) {
  const file = path.join(dataDir, DATA_STATUS_FILE);
  try {
    let prev = {};
    try {
      prev = JSON.parse(fs.readFileSync(file, "utf8"));
    } catch {
      /* first one */
    }
    const tmp = `${file}.${process.pid}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify({ ...prev, ...status }, null, 2) + "\n", { mode: 0o600 });
    fs.renameSync(tmp, file);
  } catch (e) {
    warn(`couldn't write ${file}: ${e.message}`);
  }
}

// ───────────────────────────── privileges ─────────────────────────────

/**
 * When started as root (the compose `backup` service, so it can fix the ownership of a freshly created
 * ./backups bind mount), switch to the user that owns the data directory — normally the app's user —
 * so everything we write is owned by it and we never touch the database as root.
 */
export function dropPrivileges(dataDir, { ensureDirs = [] } = {}) {
  if (typeof process.getuid !== "function" || process.getuid() !== 0) return;
  let st;
  try {
    st = fs.statSync(dataDir);
  } catch {
    return; // no data dir yet: stay as we are
  }
  if (st.uid === 0) return;
  for (const dir of ensureDirs) {
    fs.mkdirSync(dir, { recursive: true });
    const d = fs.statSync(dir);
    if (d.uid === 0) {
      try {
        fs.chownSync(dir, st.uid, st.gid);
      } catch {
        /* e.g. a read-only or foreign file system; the write will fail loudly later */
      }
    }
  }
  process.setgroups?.([st.gid]);
  process.setgid(st.gid);
  process.setuid(st.uid);
}

// ───────────────────────────── sqlite ─────────────────────────────

let sqliteMod;
/** node:sqlite without its ExperimentalWarning (same as the app does). */
export async function sqlite() {
  if (sqliteMod) return sqliteMod;
  const emit = process.emitWarning.bind(process);
  process.emitWarning = (w, ...rest) => {
    if (String(w?.message ?? w).includes("SQLite is an experimental feature")) return;
    return emit(w, ...rest);
  };
  try {
    sqliteMod = await import("node:sqlite");
  } catch {
    throw new UserError(`node:sqlite isn't available in Node ${process.version}. Use Node 22.13 or newer.`);
  }
  return sqliteMod;
}

/** Consistent snapshot of a live (WAL-mode) database, safe while the app is writing. */
export async function snapshotDatabase(dbPath, outPath) {
  const { DatabaseSync } = await sqlite();
  const src = new DatabaseSync(dbPath, { readOnly: true, timeout: 30_000 });
  try {
    src.prepare("VACUUM INTO ?").run(outPath);
  } finally {
    src.close();
  }
  const snap = new DatabaseSync(outPath, { timeout: 30_000 });
  try {
    // A single self-contained file (no -wal/-shm next to it). The app switches back to WAL on open.
    snap.exec("PRAGMA journal_mode = DELETE");
    return { schemaVersion: snap.prepare("PRAGMA user_version").get().user_version };
  } finally {
    snap.close();
  }
}

/** Checks a database file: integrity, schema version, attachments it references. */
export async function inspectDatabase(dbPath) {
  const { DatabaseSync } = await sqlite();
  const db = new DatabaseSync(dbPath, { readOnly: true });
  try {
    const check = db.prepare("PRAGMA integrity_check").all().map((r) => r.integrity_check);
    const schemaVersion = db.prepare("PRAGMA user_version").get().user_version;
    const tables = new Set(db.prepare("SELECT name FROM sqlite_master WHERE type = 'table'").all().map((r) => r.name));
    const count = (sql) => {
      try {
        return Number(db.prepare(sql).get().n);
      } catch {
        return null;
      }
    };
    const fileIds = tables.has("files") ? db.prepare("SELECT id FROM files").all().map((r) => r.id) : [];
    return {
      ok: check.length === 1 && check[0] === "ok",
      integrity: check.slice(0, 5).join("; "),
      schemaVersion,
      hasSchema: tables.has("users"),
      fileIds,
      counts: {
        accounts: count("SELECT COUNT(*) n FROM accounts"),
        users: count("SELECT COUNT(*) n FROM users"),
        vaults: count("SELECT COUNT(*) n FROM vaults"),
        items: count("SELECT COUNT(*) n FROM items WHERE deleted = 0"),
        attachments: fileIds.length,
      },
    };
  } finally {
    db.close();
  }
}

/**
 * True if another process has the database open (i.e. OpenPassword is running). In WAL mode every open
 * connection holds a shared lock, so an exclusive lock only succeeds when nobody else is connected.
 */
export async function databaseInUse(dbPath) {
  if (!fs.existsSync(dbPath)) return false;
  const { DatabaseSync } = await sqlite();
  let db;
  try {
    db = new DatabaseSync(dbPath, { timeout: 0 });
    db.exec("PRAGMA locking_mode = EXCLUSIVE");
    db.exec("BEGIN EXCLUSIVE");
    db.exec("COMMIT");
    return false;
  } catch (e) {
    if (e?.errcode === 5 || e?.errcode === 6 || /locked|busy/i.test(String(e?.message))) return true;
    throw e;
  } finally {
    db?.close();
  }
}

// ───────────────────────────── tar (ustar) ─────────────────────────────

const BLOCK = 512;
const MAX_OCTAL_SIZE = 0o77777777777;

function writeOctal(buf, value, offset, length) {
  buf.write(value.toString(8).padStart(length - 1, "0") + "\0", offset, length, "ascii");
}

function tarHeader(name, size, { mode = 0o600, mtime = Date.now(), type = "0" } = {}) {
  if (Buffer.byteLength(name) > 100) throw new Error(`Path too long for the archive: ${name}`);
  const h = Buffer.alloc(BLOCK);
  h.write(name, 0, 100, "utf8");
  writeOctal(h, mode, 100, 8);
  writeOctal(h, 0, 108, 8); // uid
  writeOctal(h, 0, 116, 8); // gid
  if (size <= MAX_OCTAL_SIZE) writeOctal(h, size, 124, 12);
  else {
    // GNU base-256 for entries ≥ 8 GiB
    h[124] = 0x80;
    let v = BigInt(size);
    for (let i = 135; i > 124; i--, v >>= 8n) h[i] = Number(v & 0xffn);
  }
  writeOctal(h, Math.floor(mtime / 1000), 136, 12);
  h.fill(0x20, 148, 156); // checksum is computed with its own field as spaces
  h.write(type, 156, 1, "ascii");
  h.write("ustar\0", 257, 6, "binary");
  h.write("00", 263, 2, "ascii");
  let sum = 0;
  for (const b of h) sum += b;
  h.write(sum.toString(8).padStart(6, "0") + "\0 ", 148, 8, "ascii");
  return h;
}

const padding = (size) => Buffer.alloc((BLOCK - (size % BLOCK)) % BLOCK);

const cstr = (buf, start, len) => {
  const s = buf.subarray(start, start + len);
  const end = s.indexOf(0);
  return s.subarray(0, end === -1 ? len : end).toString("utf8");
};

function parseNumber(buf, start, len) {
  if (buf[start] & 0x80) {
    let v = 0n;
    for (let i = start + 1; i < start + len; i++) v = (v << 8n) | BigInt(buf[i]);
    return Number(v);
  }
  const s = cstr(buf, start, len).trim();
  return s ? parseInt(s, 8) : 0;
}

function parseTarHeader(h) {
  if (h.every((b) => b === 0)) return null;
  let sum = 0;
  for (let i = 0; i < BLOCK; i++) sum += i >= 148 && i < 156 ? 0x20 : h[i];
  if (sum !== parseNumber(h, 148, 8)) throw new UserError("The archive is corrupted (bad tar header checksum).");
  const name = cstr(h, 0, 100);
  const prefix = cstr(h, 257, 5) === "ustar" ? cstr(h, 345, 155) : "";
  return { name: prefix ? `${prefix}/${name}` : name, size: parseNumber(h, 124, 12), type: String.fromCharCode(h[156] || 0x30) };
}

/** Only these paths may appear in a backup, so a crafted archive can't write anywhere else. */
function checkEntryName(raw, type) {
  const name = raw.replace(/^\.\//, "").replace(/\/$/, "");
  if (type === "5") {
    if (name === FILES_DIR) return null;
  } else if (type === "0") {
    if (name === DB_FILE || name === SECRET_FILE || name === MANIFEST_FILE) return name;
    const m = /^files\/([A-Za-z0-9_-][A-Za-z0-9._-]{0,99})$/.exec(name);
    if (m) return name;
  }
  throw new UserError(`Unexpected entry in archive: ${JSON.stringify(raw)} (type ${type}). Is this an OpenPassword backup?`);
}

/** Pulls exact byte counts out of an async iterable of Buffers. */
class ByteReader {
  constructor(iterable) {
    this.it = iterable[Symbol.asyncIterator]();
    this.buf = Buffer.alloc(0);
    this.done = false;
  }
  async fill(n) {
    while (this.buf.length < n && !this.done) {
      const { value, done } = await this.it.next();
      if (done) this.done = true;
      else this.buf = this.buf.length ? Buffer.concat([this.buf, value]) : value;
    }
  }
  async read(n) {
    await this.fill(n);
    if (this.buf.length < n) throw new UserError("The archive is truncated.");
    const out = this.buf.subarray(0, n);
    this.buf = this.buf.subarray(n);
    return out;
  }
  async *chunks(n) {
    while (n > 0) {
      if (!this.buf.length) await this.fill(1);
      if (!this.buf.length) throw new UserError("The archive is truncated.");
      const take = Math.min(n, this.buf.length);
      yield this.buf.subarray(0, take);
      this.buf = this.buf.subarray(take);
      n -= take;
    }
  }
  /** Reads to the end, so upstream checks (gzip CRC, GCM tag) run. */
  async drain() {
    this.buf = Buffer.alloc(0);
    for (;;) {
      const { done } = await this.it.next();
      if (done) return;
    }
  }
}

// ───────────────────────────── encryption ─────────────────────────────

const MAGIC = Buffer.from("2PBACKUP", "ascii");
const ENC_VERSION = 1;
const KDF_SCRYPT = 1;
const HEADER_LEN = MAGIC.length + 5 + 16 + 12 + 16; // magic, version/kdf/logN/r/p, salt, iv, check
const TAG_LEN = 16;
const scrypt = promisify(crypto.scrypt);

async function deriveKeys(passphrase, salt, logN, r, p) {
  if (logN < 14 || logN > 22 || r < 1 || r > 32 || p < 1 || p > 16) throw new UserError("Unsupported encryption parameters in backup header.");
  const out = await scrypt(passphrase.normalize("NFC"), salt, 64, { N: 2 ** logN, r, p, maxmem: 512 * 1024 * 1024 });
  return { encKey: out.subarray(0, 32), checkKey: out.subarray(32) };
}

const checkValue = (checkKey, headerWithoutCheck) =>
  crypto.createHmac("sha256", checkKey).update(headerWithoutCheck).digest().subarray(0, 16);

/**
 * Encrypted layout:
 *   "2PBACKUP" | version (1) | kdf=1 scrypt | log2 N | r | p | salt (16) | iv (12) | check (16)
 *   | AES-256-GCM ciphertext of the .tar.gz | GCM tag (16)
 * scrypt yields 64 bytes: the AES key and an HMAC key for `check`, which lets a wrong passphrase be
 * reported before decrypting anything. The whole header is GCM associated data.
 */
async function encryptTransform(passphrase) {
  const salt = crypto.randomBytes(16);
  const iv = crypto.randomBytes(12);
  const [logN, r, p] = [17, 8, 1];
  const { encKey, checkKey } = await deriveKeys(passphrase, salt, logN, r, p);
  const head = Buffer.concat([MAGIC, Buffer.from([ENC_VERSION, KDF_SCRYPT, logN, r, p]), salt, iv]);
  const header = Buffer.concat([head, checkValue(checkKey, head)]);
  const cipher = crypto.createCipheriv("aes-256-gcm", encKey, iv);
  cipher.setAAD(header);
  return async function* encrypt(source) {
    yield header;
    for await (const chunk of source) {
      const out = cipher.update(chunk);
      if (out.length) yield out;
    }
    const fin = cipher.final();
    if (fin.length) yield fin;
    yield cipher.getAuthTag();
  };
}

/**
 * Opens a backup for reading. The file descriptor is opened right away (before any privilege drop);
 * reading happens in readArchive().
 */
export function openArchive(file) {
  let fd;
  try {
    fd = fs.openSync(file, "r");
  } catch (e) {
    throw new UserError(`Can't open ${file}: ${e.code === "ENOENT" ? "no such file" : e.message}`);
  }
  const size = fs.fstatSync(fd).size;
  const head = Buffer.alloc(Math.min(HEADER_LEN, size));
  fs.readSync(fd, head, 0, head.length, 0);
  let kind;
  if (head.length >= 2 && head[0] === 0x1f && head[1] === 0x8b) kind = "gzip";
  else if (head.length === HEADER_LEN && head.subarray(0, MAGIC.length).equals(MAGIC)) kind = "encrypted";
  else {
    fs.closeSync(fd);
    throw new UserError(`${file} isn't an OpenPassword backup.`);
  }
  return { file, fd, size, kind, header: head, encrypted: kind === "encrypted" };
}

async function decryptStages(archive, passphrase) {
  if (!archive.encrypted) return { source: fs.createReadStream(null, { fd: archive.fd, start: 0, autoClose: false }), stages: [] };
  if (!passphrase) throw new UserError("This backup is encrypted. Set BACKUP_PASSPHRASE (or BACKUP_PASSPHRASE_FILE) to its passphrase.");
  const h = archive.header;
  if (h[MAGIC.length] !== ENC_VERSION || h[MAGIC.length + 1] !== KDF_SCRYPT) throw new UserError("Unsupported backup encryption version.");
  const [logN, r, p] = [h[MAGIC.length + 2], h[MAGIC.length + 3], h[MAGIC.length + 4]];
  const salt = h.subarray(MAGIC.length + 5, MAGIC.length + 21);
  const iv = h.subarray(MAGIC.length + 21, MAGIC.length + 33);
  const check = h.subarray(MAGIC.length + 33, HEADER_LEN);
  const { encKey, checkKey } = await deriveKeys(passphrase, salt, logN, r, p);
  if (!crypto.timingSafeEqual(check, checkValue(checkKey, h.subarray(0, MAGIC.length + 33)))) {
    throw new UserError("Wrong passphrase for this backup.");
  }
  if (archive.size < HEADER_LEN + TAG_LEN) throw new UserError("The archive is truncated.");
  const tag = Buffer.alloc(TAG_LEN);
  fs.readSync(archive.fd, tag, 0, TAG_LEN, archive.size - TAG_LEN);
  const decipher = crypto.createDecipheriv("aes-256-gcm", encKey, iv);
  decipher.setAAD(h);
  decipher.setAuthTag(tag);
  async function* decrypt(source) {
    for await (const chunk of source) {
      const out = decipher.update(chunk);
      if (out.length) yield out;
    }
    let fin;
    try {
      fin = decipher.final();
    } catch {
      throw new UserError("The backup failed its integrity check (authentication tag mismatch): it is corrupted or was modified.");
    }
    if (fin.length) yield fin;
  }
  const end = archive.size - TAG_LEN - 1;
  const source = end >= HEADER_LEN ? fs.createReadStream(null, { fd: archive.fd, start: HEADER_LEN, end, autoClose: false }) : Readable.from([]);
  return { source, stages: [decrypt] };
}

// ───────────────────────────── writing ─────────────────────────────

const sha256 = () => crypto.createHash("sha256");

async function* fileChunks(filePath, entryName, entries, missing, { optional = false } = {}) {
  let fh;
  try {
    fh = await fsp.open(filePath, "r");
  } catch (e) {
    if (e.code === "ENOENT") {
      if (!optional) missing.push(entryName);
      return;
    }
    throw e;
  }
  try {
    const st = await fh.stat();
    const hash = sha256();
    yield tarHeader(entryName, st.size, { mtime: st.mtimeMs });
    const buf = Buffer.alloc(1024 * 1024);
    let left = st.size;
    while (left > 0) {
      const { bytesRead } = await fh.read(buf, 0, Math.min(buf.length, left), null);
      if (bytesRead === 0) throw new Error(`${entryName} shrank while it was being backed up`);
      const chunk = Buffer.from(buf.subarray(0, bytesRead));
      hash.update(chunk);
      left -= bytesRead;
      yield chunk;
    }
    yield padding(st.size);
    entries.push({ path: entryName, size: st.size, sha256: hash.digest("hex") });
  } finally {
    await fh.close();
  }
}

/** Like fileChunks, for an attachment in the S3 bucket (streamed, not written to disk first). */
async function* objectChunks(s3, name, entryName, entries, missing) {
  const object = await s3.get(name);
  if (!object) {
    missing.push(entryName);
    return;
  }
  if (!Number.isInteger(object.size)) throw new Error(`${entryName}: the storage didn't say how large it is`);
  yield tarHeader(entryName, object.size);
  const hash = sha256();
  let got = 0;
  for await (const chunk of object.body) {
    hash.update(chunk);
    got += chunk.length;
    yield Buffer.from(chunk);
  }
  if (got !== object.size) throw new Error(`${entryName}: the download was cut short (${got} of ${object.size} bytes)`);
  yield padding(object.size);
  entries.push({ path: entryName, size: object.size, sha256: hash.digest("hex") });
}

/**
 * Writes an archive of `snapshotPath` (already a consistent db copy), the data dir's server.secret and the
 * attachments, plus a manifest. Returns the manifest. `s3`: the bucket holding attachments, if any;
 * `includeAttachments: false` leaves the bucket's out (files still in the data directory are always copied).
 */
export async function writeArchive({ outPath, snapshotPath, dataDir, schemaVersion, passphrase, s3 = null, includeAttachments = true }) {
  const info = buildInfo();
  const entries = [];
  const missing = [];
  const manifest = {
    format: "openpassword-backup",
    formatVersion: 1,
    createdAt: new Date().toISOString(),
    appVersion: info.appVersion,
    schemaVersion,
    encrypted: !!passphrase,
    attachments: { storage: s3 ? "s3" : "disk", included: includeAttachments },
    files: entries,
  };

  async function* tarStream() {
    yield* fileChunks(snapshotPath, DB_FILE, entries, missing);
    yield* fileChunks(path.join(dataDir, SECRET_FILE), SECRET_FILE, entries, missing, { optional: true });
    // The snapshot was taken first, so every attachment it references is already on disk now.
    // (Attachments are written before their row is inserted and never modified afterwards.)
    let names = [];
    try {
      names = (await fsp.readdir(path.join(dataDir, FILES_DIR), { withFileTypes: true }))
        .filter((d) => d.isFile() && /^[A-Za-z0-9_-][A-Za-z0-9._-]{0,99}$/.test(d.name))
        .map((d) => d.name)
        .sort();
    } catch (e) {
      if (e.code !== "ENOENT") throw e;
    }
    yield tarHeader(`${FILES_DIR}/`, 0, { mode: 0o700, type: "5" });
    for (const n of names) yield* fileChunks(path.join(dataDir, FILES_DIR, n), `${FILES_DIR}/${n}`, entries, missing, { optional: true });
    if (s3 && includeAttachments) {
      // what the snapshot references and isn't a local file
      const local = new Set(names);
      const { fileIds } = await inspectDatabase(snapshotPath);
      for (const id of fileIds.sort()) if (!local.has(id)) yield* objectChunks(s3, id, `${FILES_DIR}/${id}`, entries, missing);
    }
    if (missing.length) manifest.missing = missing;
    const json = Buffer.from(JSON.stringify(manifest, null, 2) + "\n");
    yield tarHeader(MANIFEST_FILE, json.length);
    yield json;
    yield padding(json.length);
    yield Buffer.alloc(BLOCK * 2); // end of archive
  }

  const stages = [Readable.from(tarStream()), zlib.createGzip({ level: 6 })];
  if (passphrase) stages.push(await encryptTransform(passphrase));
  const out = fs.createWriteStream(outPath, { flags: "wx", mode: 0o600 });
  stages.push(out);
  await pipeline(stages);
  // Make sure the bytes are on disk before we call the backup good.
  const fd = fs.openSync(outPath, "r");
  try {
    fs.fsyncSync(fd);
  } finally {
    fs.closeSync(fd);
  }
  return manifest;
}

// ───────────────────────────── reading / verifying ─────────────────────────────

/**
 * Reads a whole archive, checking every entry against the manifest and the database's integrity.
 * With `extractTo`, entries are written there (a fresh directory); otherwise only the database is
 * written to a temporary file for checking. Throws a UserError on any problem.
 */
export async function readArchive(archive, { passphrase, extractTo, tmpDir }) {
  const { source, stages } = await decryptStages(archive, passphrase);
  const seen = new Map();
  let manifestBuf = null;
  const workDir = extractTo ?? fs.mkdtempSync(path.join(tmpDir, ".verify-"));
  if (extractTo) fs.mkdirSync(path.join(extractTo, FILES_DIR), { recursive: true, mode: 0o700 });

  async function consume(stream) {
    const r = new ByteReader(stream);
    for (;;) {
      const raw = await r.read(BLOCK).catch((e) => {
        throw e instanceof UserError ? new UserError("The archive ended without an end-of-archive marker (truncated?).") : e;
      });
      const h = parseTarHeader(raw);
      if (!h) break;
      const name = checkEntryName(h.name, h.type);
      const padded = h.size + padding(h.size).length;
      if (name === null) {
        for await (const _ of r.chunks(padded)); // directory entry (size 0)
        continue;
      }
      if (seen.has(name) || (name === MANIFEST_FILE && manifestBuf)) throw new UserError(`Duplicate entry in archive: ${name}`);
      const hash = sha256();
      if (name === MANIFEST_FILE) {
        if (h.size > 50 * 1024 * 1024) throw new UserError("Manifest too large.");
        const parts = [];
        for await (const c of r.chunks(h.size)) parts.push(Buffer.from(c));
        manifestBuf = Buffer.concat(parts);
      } else {
        const keep = extractTo || name === DB_FILE;
        const fd = keep ? fs.openSync(path.join(workDir, name), "wx", 0o600) : null;
        try {
          for await (const c of r.chunks(h.size)) {
            hash.update(c);
            if (fd !== null) fs.writeSync(fd, c);
          }
          if (fd !== null) fs.fsyncSync(fd);
        } finally {
          if (fd !== null) fs.closeSync(fd);
        }
        seen.set(name, { size: h.size, sha256: hash.digest("hex") });
      }
      for await (const _ of r.chunks(padded - h.size));
    }
    await r.drain();
  }

  try {
    await pipeline([source, ...stages, zlib.createGunzip(), consume]);
    if (!manifestBuf) throw new UserError("The archive has no manifest.json.");
    let manifest;
    try {
      manifest = JSON.parse(manifestBuf.toString("utf8"));
    } catch {
      throw new UserError("The archive's manifest.json is not valid JSON.");
    }
    if (manifest.format !== "openpassword-backup" || !Array.isArray(manifest.files)) throw new UserError("Not an OpenPassword backup manifest.");
    if (manifest.formatVersion !== 1) throw new UserError(`Unsupported backup format version ${manifest.formatVersion}.`);
    const listed = new Set();
    for (const f of manifest.files) {
      const got = seen.get(f.path);
      if (!got) throw new UserError(`${f.path} is listed in the manifest but missing from the archive.`);
      if (got.size !== f.size || got.sha256 !== f.sha256) throw new UserError(`Checksum mismatch for ${f.path}.`);
      listed.add(f.path);
    }
    for (const name of seen.keys()) if (!listed.has(name)) throw new UserError(`${name} is in the archive but not in the manifest.`);
    if (!seen.has(DB_FILE)) throw new UserError("The archive contains no database.");

    const db = await inspectDatabase(path.join(workDir, DB_FILE));
    if (!db.ok) throw new UserError(`The database in the backup failed its integrity check: ${db.integrity}`);
    if (!db.hasSchema) throw new UserError("The database in the backup has no OpenPassword tables.");
    if (db.schemaVersion !== manifest.schemaVersion) {
      throw new UserError(`Schema version mismatch: manifest says ${manifest.schemaVersion}, database has ${db.schemaVersion}.`);
    }
    const missingAttachments = db.fileIds.filter((id) => !seen.has(`${FILES_DIR}/${id}`));
    const bytes = [...seen.values()].reduce((a, b) => a + b.size, 0);
    return { manifest, db, missingAttachments, entries: seen.size, bytes, hasSecret: seen.has(SECRET_FILE) };
  } catch (e) {
    if (e?.code === "Z_DATA_ERROR" || e?.code === "Z_BUF_ERROR" || e?.code === "ERR_STREAM_PREMATURE_CLOSE") {
      throw new UserError(`The archive is corrupted (${e.message}).`);
    }
    throw e;
  } finally {
    if (!extractTo) fs.rmSync(workDir, { recursive: true, force: true });
  }
}

export function closeArchive(archive) {
  try {
    fs.closeSync(archive.fd);
  } catch {
    /* already closed */
  }
}

/** Backups in a directory, newest first. */
export function listArchives(dir) {
  let names = [];
  try {
    names = fs.readdirSync(dir);
  } catch (e) {
    if (e.code === "ENOENT") return [];
    throw e;
  }
  return names
    .map((name) => ({ name, m: ARCHIVE_RE.exec(name) }))
    .filter((x) => x.m)
    .map(({ name, m }) => {
      const s = m[1];
      const time = Date.UTC(+s.slice(0, 4), +s.slice(4, 6) - 1, +s.slice(6, 8), +s.slice(9, 11), +s.slice(11, 13), +s.slice(13, 15));
      const st = fs.statSync(path.join(dir, name));
      return { name, path: path.join(dir, name), time, size: st.size, encrypted: name.endsWith(".enc") };
    })
    .sort((a, b) => b.time - a.time || b.name.localeCompare(a.name));
}

export function timestamp(d = new Date()) {
  return d.toISOString().replace(/[-:]/g, "").replace(/\.\d+Z$/, "Z");
}
