/**
 * A small ZIP reader and writer (PKWARE APPNOTE 6.3): stored and deflated entries, ZIP64 sizes and offsets
 * when reading, UTF-8 names. No dependencies: deflate goes through the platform's DecompressionStream /
 * CompressionStream ("deflate-raw"), available in browsers, Node 18+, Bun and Deno.
 *
 * Used for 1Password .1pux files, Dashlane / Proton Pass / Bitwarden archives, and the payload of OpenPassword's
 * encrypted export.
 */
import { concatBytes, fromUtf8, utf8 } from "../encoding.ts";
import { t } from "../i18n/index.ts";

export interface ZipEntry {
  name: string;
  size: number;
  compressedSize: number;
  method: number;
  dir: boolean;
  /** decompresses the entry (checks its CRC-32) */
  read(): Promise<Uint8Array<ArrayBuffer>>;
  text(): Promise<string>;
}

export class ZipError extends Error {}

const SIG_LOCAL = 0x04034b50;
const SIG_CENTRAL = 0x02014b50;
const SIG_EOCD = 0x06054b50;
const SIG_EOCD64 = 0x06064b50;
const SIG_EOCD64_LOC = 0x07064b50;

export const isZip = (b: Uint8Array) => b.length >= 4 && b[0] === 0x50 && b[1] === 0x4b && (b[2] === 3 || b[2] === 5) && (b[3] === 4 || b[3] === 6);

// ───────────────────────────── CRC-32 ─────────────────────────────

let CRC_TABLE: Uint32Array | null = null;
export function crc32(data: Uint8Array, crc = 0): number {
  if (!CRC_TABLE) {
    CRC_TABLE = new Uint32Array(256);
    for (let n = 0; n < 256; n++) {
      let c = n;
      for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
      CRC_TABLE[n] = c >>> 0;
    }
  }
  let c = ~crc >>> 0;
  for (let i = 0; i < data.length; i++) c = CRC_TABLE[(c ^ data[i]) & 0xff] ^ (c >>> 8);
  return ~c >>> 0;
}

// ───────────────────────────── streams ─────────────────────────────

async function pipe(data: Uint8Array<ArrayBuffer>, stream: { readable: ReadableStream<Uint8Array>; writable: WritableStream<BufferSource> }): Promise<Uint8Array<ArrayBuffer>> {
  const writer = stream.writable.getWriter();
  const done = writer.write(data).then(() => writer.close());
  const chunks: Uint8Array[] = [];
  const reader = stream.readable.getReader();
  for (;;) {
    const { value, done: end } = await reader.read();
    if (end) break;
    chunks.push(value);
  }
  await done;
  return concatBytes(...chunks);
}

function streams() {
  const g = globalThis as { DecompressionStream?: typeof DecompressionStream; CompressionStream?: typeof CompressionStream };
  if (!g.DecompressionStream || !g.CompressionStream) throw new ZipError(t("This app can't open compressed files here (no CompressionStream support)."));
  return { D: g.DecompressionStream, C: g.CompressionStream };
}

export async function inflateRaw(data: Uint8Array<ArrayBuffer>): Promise<Uint8Array<ArrayBuffer>> {
  return pipe(data, new (streams().D)("deflate-raw"));
}

export async function deflateRaw(data: Uint8Array<ArrayBuffer>): Promise<Uint8Array<ArrayBuffer>> {
  return pipe(data, new (streams().C)("deflate-raw"));
}

export async function gunzip(data: Uint8Array<ArrayBuffer>): Promise<Uint8Array<ArrayBuffer>> {
  return pipe(data, new (streams().D)("gzip"));
}

// ───────────────────────────── reading ─────────────────────────────

export function readZip(bytes: Uint8Array<ArrayBuffer>): ZipEntry[] {
  const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const u16 = (o: number) => dv.getUint16(o, true);
  const u32 = (o: number) => dv.getUint32(o, true);
  const u64 = (o: number) => {
    const lo = dv.getUint32(o, true);
    const hi = dv.getUint32(o + 4, true);
    if (hi > 0x1fffff) throw new ZipError(t("ZIP entry too large"));
    return hi * 0x100000000 + lo;
  };
  // End of central directory: search backwards (the comment can be up to 64 KiB).
  let eocd = -1;
  for (let i = bytes.length - 22; i >= Math.max(0, bytes.length - 22 - 0xffff); i--) {
    if (u32(i) === SIG_EOCD) {
      eocd = i;
      break;
    }
  }
  if (eocd < 0) throw new ZipError(t("Not a ZIP file (no central directory)"));
  let count = u16(eocd + 10);
  let cdOffset = u32(eocd + 16);
  if ((count === 0xffff || cdOffset === 0xffffffff) && eocd >= 20 && u32(eocd - 20) === SIG_EOCD64_LOC) {
    const at = u64(eocd - 20 + 8);
    if (u32(at) !== SIG_EOCD64) throw new ZipError(t("Damaged ZIP64 directory"));
    count = u64(at + 32);
    cdOffset = u64(at + 48);
  }
  const entries: ZipEntry[] = [];
  let p = cdOffset;
  for (let n = 0; n < count; n++) {
    if (p + 46 > bytes.length || u32(p) !== SIG_CENTRAL) throw new ZipError(t("Damaged ZIP central directory"));
    const flags = u16(p + 8);
    const method = u16(p + 10);
    const crc = u32(p + 16);
    let csize = u32(p + 20);
    let size = u32(p + 24);
    const nameLen = u16(p + 28);
    const extraLen = u16(p + 30);
    const commentLen = u16(p + 32);
    let local = u32(p + 42);
    const nameBytes = bytes.subarray(p + 46, p + 46 + nameLen);
    // bit 11 = UTF-8; most tools write UTF-8 names anyway, so decode as UTF-8 either way
    void flags;
    const name = fromUtf8(nameBytes);
    // ZIP64 extended information
    let e = p + 46 + nameLen;
    const extraEnd = e + extraLen;
    while (e + 4 <= extraEnd) {
      const id = u16(e);
      const len = u16(e + 2);
      if (id === 0x0001) {
        let q = e + 4;
        if (size === 0xffffffff) {
          size = u64(q);
          q += 8;
        }
        if (csize === 0xffffffff) {
          csize = u64(q);
          q += 8;
        }
        if (local === 0xffffffff) local = u64(q);
      }
      e += 4 + len;
    }
    p = extraEnd + commentLen;
    const dir = name.endsWith("/");
    const entry: ZipEntry = {
      name,
      size,
      compressedSize: csize,
      method,
      dir,
      async read() {
        if (u32(local) !== SIG_LOCAL) throw new ZipError(t("Damaged ZIP entry {name}", { name }));
        const start = local + 30 + u16(local + 26) + u16(local + 28);
        const raw = bytes.slice(start, start + csize);
        let out: Uint8Array<ArrayBuffer>;
        if (method === 0) out = raw;
        else if (method === 8) out = await inflateRaw(raw);
        else throw new ZipError(t("{name}: unsupported compression method {method}", { name, method }));
        if (out.length !== size || crc32(out) !== crc) throw new ZipError(t("{name}: the file is damaged (checksum mismatch)", { name }));
        return out;
      },
      async text() {
        return fromUtf8(await entry.read()).replace(/^﻿/, "");
      },
    };
    entries.push(entry);
  }
  return entries;
}

/** Finds an entry by exact name, or by name ignoring case and any leading folders when `loose`. */
export function zipEntry(entries: ZipEntry[], name: string, loose = false): ZipEntry | undefined {
  const exact = entries.find((e) => e.name === name);
  if (exact || !loose) return exact;
  const n = name.toLowerCase();
  return entries.find((e) => !e.dir && (e.name.toLowerCase() === n || e.name.toLowerCase().endsWith("/" + n)));
}

// ───────────────────────────── writing ─────────────────────────────

export interface ZipInput {
  name: string;
  data: Uint8Array<ArrayBuffer> | string;
  /** modification time (default: now) */
  date?: Date;
}

function dosTime(d: Date): { time: number; date: number } {
  const y = Math.max(1980, d.getFullYear());
  return {
    time: (d.getHours() << 11) | (d.getMinutes() << 5) | (d.getSeconds() >> 1),
    date: ((y - 1980) << 9) | ((d.getMonth() + 1) << 5) | d.getDate(),
  };
}

/** Writes a ZIP archive. `compress` deflates entries that get smaller (default true). */
export async function writeZip(files: ZipInput[], o: { compress?: boolean } = {}): Promise<Uint8Array<ArrayBuffer>> {
  const compress = o.compress ?? true;
  const locals: Uint8Array[] = [];
  const centrals: Uint8Array[] = [];
  let offset = 0;
  for (const f of files) {
    const name = utf8(f.name);
    const data = typeof f.data === "string" ? utf8(f.data) : f.data;
    const crc = crc32(data);
    let body: Uint8Array = data;
    let method = 0;
    if (compress && data.length > 64) {
      const d = await deflateRaw(data);
      if (d.length < data.length) {
        body = d;
        method = 8;
      }
    }
    if (offset + body.length + 30 + name.length > 0xfffffff0 || data.length > 0xfffffff0) throw new ZipError(t("Archive too large"));
    const { time, date } = dosTime(f.date ?? new Date());
    const lh = new DataView(new ArrayBuffer(30));
    lh.setUint32(0, SIG_LOCAL, true);
    lh.setUint16(4, 20, true);
    lh.setUint16(6, 0x0800, true); // UTF-8 names
    lh.setUint16(8, method, true);
    lh.setUint16(10, time, true);
    lh.setUint16(12, date, true);
    lh.setUint32(14, crc, true);
    lh.setUint32(18, body.length, true);
    lh.setUint32(22, data.length, true);
    lh.setUint16(26, name.length, true);
    lh.setUint16(28, 0, true);
    const ch = new DataView(new ArrayBuffer(46));
    ch.setUint32(0, SIG_CENTRAL, true);
    ch.setUint16(4, 20, true);
    ch.setUint16(6, 20, true);
    ch.setUint16(8, 0x0800, true);
    ch.setUint16(10, method, true);
    ch.setUint16(12, time, true);
    ch.setUint16(14, date, true);
    ch.setUint32(16, crc, true);
    ch.setUint32(20, body.length, true);
    ch.setUint32(24, data.length, true);
    ch.setUint16(28, name.length, true);
    ch.setUint32(42, offset, true);
    locals.push(new Uint8Array(lh.buffer), name, body);
    centrals.push(new Uint8Array(ch.buffer), name);
    offset += 30 + name.length + body.length;
  }
  const cd = concatBytes(...centrals);
  const end = new DataView(new ArrayBuffer(22));
  end.setUint32(0, SIG_EOCD, true);
  end.setUint16(8, files.length, true);
  end.setUint16(10, files.length, true);
  end.setUint32(12, cd.length, true);
  end.setUint32(16, offset, true);
  return concatBytes(...locals, cd, new Uint8Array(end.buffer));
}
