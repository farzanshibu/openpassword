/**
 * A small QR code encoder (ISO/IEC 18004): byte mode, error correction level M, versions 1-10 (up to 213 bytes),
 * enough for joining a Wi-Fi network. Checked in tests/qr.test.ts against codes made by another encoder.
 */

/** per version, level M: error correction bytes per block, then [blocks, data bytes] groups */
const BLOCKS: [number, [number, number][]][] = [
  [10, [[1, 16]]],
  [16, [[1, 28]]],
  [26, [[1, 44]]],
  [18, [[2, 32]]],
  [24, [[2, 43]]],
  [16, [[4, 27]]],
  [18, [[4, 31]]],
  [22, [[2, 38], [2, 39]]],
  [22, [[3, 36], [2, 37]]],
  [26, [[4, 43], [1, 44]]],
];
const ALIGN = [[], [6, 18], [6, 22], [6, 26], [6, 30], [6, 34], [6, 22, 38], [6, 24, 42], [6, 26, 46], [6, 28, 50]];

const EXP = new Uint8Array(512);
const LOG = new Uint8Array(256);
for (let i = 0, x = 1; i < 255; i++) {
  EXP[i] = EXP[i + 255] = x;
  LOG[x] = i;
  x = (x << 1) ^ (x & 0x80 ? 0x11d : 0);
}
const mul = (a: number, b: number) => (a && b ? EXP[LOG[a] + LOG[b]] : 0);

function errorCorrection(data: number[], n: number): number[] {
  let gen = [1];
  for (let i = 0; i < n; i++) {
    const next = new Array<number>(gen.length + 1).fill(0);
    gen.forEach((g, j) => {
      next[j] ^= g;
      next[j + 1] ^= mul(g, EXP[i]);
    });
    gen = next;
  }
  const rem = [...data, ...new Array<number>(n).fill(0)];
  for (let i = 0; i < data.length; i++) {
    const f = rem[i];
    if (f) gen.forEach((g, j) => (rem[i + j] ^= mul(g, f)));
  }
  return rem.slice(data.length);
}

function codewords(bytes: Uint8Array, version: number): number[] {
  const [ecc, groups] = BLOCKS[version - 1];
  const capacity = groups.reduce((n, [count, size]) => n + count * size, 0);
  const bits: number[] = [];
  const push = (v: number, n: number) => {
    for (let i = n - 1; i >= 0; i--) bits.push((v >> i) & 1);
  };
  push(4, 4); // byte mode
  push(bytes.length, version < 10 ? 8 : 16);
  for (const b of bytes) push(b, 8);
  push(0, Math.min(4, capacity * 8 - bits.length));
  while (bits.length % 8) bits.push(0);
  const data: number[] = [];
  for (let i = 0; i < bits.length; i += 8) data.push(parseInt(bits.slice(i, i + 8).join(""), 2));
  for (let pad = 0xec; data.length < capacity; pad ^= 0xec ^ 0x11) data.push(pad);

  const blocks: number[][] = [];
  for (const [count, size] of groups) for (let i = 0; i < count; i++) blocks.push(data.splice(0, size));
  const checks = blocks.map((b) => errorCorrection(b, ecc));
  const out: number[] = [];
  const longest = Math.max(...blocks.map((b) => b.length));
  for (let i = 0; i < longest; i++) for (const b of blocks) if (i < b.length) out.push(b[i]);
  for (let i = 0; i < ecc; i++) for (const c of checks) out.push(c[i]);
  return out;
}

const MASKS: ((r: number, c: number) => boolean)[] = [
  (r, c) => (r + c) % 2 === 0,
  (r) => r % 2 === 0,
  (_, c) => c % 3 === 0,
  (r, c) => (r + c) % 3 === 0,
  (r, c) => (Math.floor(r / 2) + Math.floor(c / 3)) % 2 === 0,
  (r, c) => ((r * c) % 2) + ((r * c) % 3) === 0,
  (r, c) => (((r * c) % 2) + ((r * c) % 3)) % 2 === 0,
  (r, c) => (((r + c) % 2) + ((r * c) % 3)) % 2 === 0,
];

/** remainder of a BCH code: `value` followed by `bits` check bits */
function bch(value: number, poly: number, bits: number): number {
  let v = value << bits;
  const top = 31 - Math.clz32(poly);
  while (v && 31 - Math.clz32(v) >= top) v ^= poly << (31 - Math.clz32(v) - top);
  return (value << bits) | v;
}

type Grid = (boolean | null)[][];

function functionPatterns(version: number): Grid {
  const n = 17 + 4 * version;
  const g: Grid = Array.from({ length: n }, () => new Array<boolean | null>(n).fill(null));
  const finder = (r: number, c: number) => {
    for (let i = -1; i <= 7; i++)
      for (let j = -1; j <= 7; j++) {
        if (r + i < 0 || r + i >= n || c + j < 0 || c + j >= n) continue;
        const d = Math.max(Math.abs(i - 3), Math.abs(j - 3));
        g[r + i][c + j] = d <= 1 || d === 3;
      }
  };
  finder(0, 0);
  finder(0, n - 7);
  finder(n - 7, 0);
  for (const r of ALIGN[version - 1])
    for (const c of ALIGN[version - 1]) {
      if (g[r][c] !== null) continue; // where a finder is
      for (let i = -2; i <= 2; i++) for (let j = -2; j <= 2; j++) g[r + i][c + j] = Math.max(Math.abs(i), Math.abs(j)) !== 1;
    }
  for (let i = 8; i < n - 8; i++) g[6][i] = g[i][6] = i % 2 === 0;
  if (version >= 7) {
    const v = bch(version, 0x1f25, 12);
    for (let i = 0; i < 18; i++) {
      const bit = ((v >> i) & 1) === 1;
      g[Math.floor(i / 3)][n - 11 + (i % 3)] = bit;
      g[n - 11 + (i % 3)][Math.floor(i / 3)] = bit;
    }
  }
  return g;
}

/** the 15 format bits: level M is 00, then the mask */
function drawFormat(g: Grid, mask: number) {
  const n = g.length;
  const f = bch(mask, 0x537, 10) ^ 0x5412;
  const bit = (i: number) => ((f >> i) & 1) === 1;
  for (let i = 0; i < 15; i++) {
    // around the top left finder…
    if (i < 6) g[i][8] = bit(i);
    else if (i < 8) g[i + 1][8] = bit(i);
    else if (i === 8) g[8][7] = bit(i);
    else g[8][14 - i] = bit(i);
    // …and split over the other two
    if (i < 8) g[8][n - 1 - i] = bit(i);
    else g[n - 15 + i][8] = bit(i);
  }
  g[n - 8][8] = true;
}

function penalty(g: boolean[][]): number {
  const n = g.length;
  let score = 0;
  const lines = [...g, ...g.map((_, i) => g.map((row) => row[i]))];
  for (const line of lines) {
    for (let i = 0, run = 1; i < n; i += run) {
      run = 1;
      while (i + run < n && line[i + run] === line[i]) run++;
      if (run >= 5) score += run - 2;
    }
    const s = line.map((b) => (b ? "1" : "0")).join("");
    for (let i = 0; i + 11 <= n; i++) if (s.startsWith("10111010000", i) || s.startsWith("00001011101", i)) score += 40;
  }
  let dark = 0;
  for (let r = 0; r < n; r++)
    for (let c = 0; c < n; c++) {
      if (g[r][c]) dark++;
      if (r && c && g[r][c] === g[r - 1][c] && g[r][c] === g[r][c - 1] && g[r][c] === g[r - 1][c - 1]) score += 3;
    }
  return score + Math.floor(Math.abs((dark * 100) / (n * n) - 50) / 5) * 10;
}

/** The modules of a QR code (true: dark), without the quiet zone; null when the text is too long. */
export function qrModules(text: string, forceMask?: number): boolean[][] | null {
  const bytes = new TextEncoder().encode(text);
  const version = BLOCKS.findIndex(([, groups], i) => bytes.length + (i < 9 ? 2 : 3) <= groups.reduce((n, [count, size]) => n + count * size, 0)) + 1;
  if (!version) return null;
  const data = codewords(bytes, version);
  const base = functionPatterns(version);
  drawFormat(base, 0); // reserves the places
  const n = base.length;
  const free: [number, number][] = [];
  for (let right = n - 1, up = true; right > 0; right -= 2, up = !up) {
    if (right === 6) right--; // the vertical timing pattern
    for (let i = 0; i < n; i++) for (const c of [right, right - 1]) if (base[up ? n - 1 - i : i][c] === null) free.push([up ? n - 1 - i : i, c]);
  }
  let best: { score: number; g: boolean[][] } | null = null;
  for (let mask = 0; mask < 8; mask++) {
    if (forceMask !== undefined && mask !== forceMask) continue;
    const g = base.map((row) => [...row]);
    free.forEach(([r, c], i) => {
      const bit = i >> 3 < data.length ? ((data[i >> 3] >> (7 - (i & 7))) & 1) === 1 : false;
      g[r][c] = bit !== MASKS[mask](r, c);
    });
    drawFormat(g, mask);
    const score = penalty(g as boolean[][]);
    if (!best || score < best.score) best = { score, g: g as boolean[][] };
  }
  return best!.g;
}
