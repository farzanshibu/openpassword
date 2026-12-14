/**
 * OpenPassword brand geometry and palette — the single source of truth for every master SVG.
 *
 * The mark is "the Open Key": a bold O with one segment cut out on the diagonal and drawn part of the way out
 * of its slot. The O is open — you can see exactly how it is made — and the piece that opens it is cut from
 * the ring itself, so it fits one place only.
 *
 * Everything is drawn as filled shapes (no strokes) on a 512 × 512 design canvas and combined with
 * paper.js booleans, so the masters are clean single paths per region.
 */
import { createRequire } from "node:module";
import { makeFillet } from "./lib/fillet.mjs";

const require = createRequire(import.meta.url);
export const paper = require("paper/dist/paper-core.js");
paper.setup(new paper.Size(2048, 2048));

const P = (x, y) => new paper.Point(x, y);
const rad = (a) => (a * Math.PI) / 180;

/* ───────────── colour ───────────── */

/** OKLCH → sRGB hex (gamut-clipped) */
export function oklch(L, C, H) {
  const a = C * Math.cos(rad(H));
  const b = C * Math.sin(rad(H));
  const l = (L + 0.3963377774 * a + 0.2158037573 * b) ** 3;
  const m = (L - 0.1055613458 * a - 0.0638541728 * b) ** 3;
  const s = (L - 0.0894841775 * a - 1.291485548 * b) ** 3;
  const rgb = [
    4.0767416621 * l - 3.3077115913 * m + 0.2309699292 * s,
    -1.2684380046 * l + 2.6097574011 * m - 0.3413193965 * s,
    -0.0041960863 * l - 0.7034186147 * m + 1.707614701 * s,
  ];
  return (
    "#" +
    rgb
      .map((x) => {
        x = Math.min(1, Math.max(0, x));
        x = x <= 0.0031308 ? 12.92 * x : 1.055 * x ** (1 / 2.4) - 0.055;
        return Math.round(x * 255).toString(16).padStart(2, "0");
      })
      .join("")
  );
}

export function luminance(hex) {
  const v = [1, 3, 5]
    .map((i) => parseInt(hex.slice(i, i + 2), 16) / 255)
    .map((c) => (c <= 0.04045 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4));
  return 0.2126 * v[0] + 0.7152 * v[1] + 0.0722 * v[2];
}
export function contrast(a, b) {
  const [x, y] = [luminance(a), luminance(b)].sort((p, q) => q - p);
  return (x + 0.05) / (y + 0.05);
}

/** Brand palette. OKLCH is the definition; hex is derived. */
export const PALETTE = {
  irisTop: { oklch: [0.56, 0.215, 268], role: "Field, top of the vertical gradient (light appearance)" },
  irisBottom: { oklch: [0.47, 0.225, 271], role: "Field, bottom of the vertical gradient (light appearance)" },
  mist: { oklch: [0.84, 0.08, 264], role: "The key piece on the iris field" },
  snow: { oklch: [0.985, 0.006, 265], role: "The ring; text on dark" },
  midnightTop: { oklch: [0.31, 0.11, 272], role: "Field, top (dark appearance)" },
  midnightBottom: { oklch: [0.22, 0.085, 274], role: "Field, bottom (dark appearance)" },
  irisGlow: { oklch: [0.66, 0.19, 268], role: "The key piece on the midnight field" },
  ink: { oklch: [0.2, 0.04, 272], role: "Wordmark and monochrome mark on light backgrounds" },
};
export const C = Object.fromEntries(Object.entries(PALETTE).map(([k, v]) => [k, oklch(...v.oklch)]));
/** a flat stand-in for the gradient (emails, single-colour contexts) */
C.iris = oklch(0.515, 0.22, 269.5);

/* ───────────── shape helpers ───────────── */

const opts = { insert: false };
export const unite = (list) => list.reduce((u, s) => u.unite(s, opts));
export const subtract = (a, b) => a.subtract(b, opts);
export const intersect = (a, b) => a.intersect(b, opts);
const fillet = makeFillet(paper);
const disc = (x, y, r) => new paper.Path.Circle({ center: P(x, y), radius: r, insert: false });

/* ───────────── the open O ───────────── */

/**
 * The regular mark (for anything drawn larger than ~32 px) and the small optical size (narrower key, wider
 * joints and a smaller bore, so the slot survives at 16–32 px). Units are the 512 design canvas; both are
 * centred on (256, 256) by their ink bounds.
 *   R, r   outer and inner radius of the ring
 *   key    half width of the key piece          gap   clearance on each side of it in the slot
 *   lift   how far the key is drawn out         f     corner softening
 * The slot runs outwards at 45° to the upper right.
 */
export const OPEN = {
  regular: { R: 164, r: 78, key: 50, gap: 18, lift: 28, f: 16 },
  small: { R: 166, r: 70, key: 42, gap: 24, lift: 34, f: 14 },
};

/** a band of half width hw running from the centre (256,256) out at 45° */
function slot(hw) {
  const c = P(256, 256);
  const out = P(1, -1).normalize(300);
  const side = P(1, 1).normalize(hw);
  return new paper.Path({ segments: [c.subtract(side), c.add(out).subtract(side), c.add(out).add(side), c.add(side)], closed: true, insert: false });
}

/** → { ring, key, full } paper paths for one optical size */
export function openO(spec = OPEN.regular) {
  const { R, r, key: hw, gap, lift, f } = spec;
  const annulus = subtract(disc(256, 256, R), disc(256, 256, r));
  const ring = fillet(subtract(annulus, slot(hw + gap)), f);
  const piece = intersect(annulus, slot(hw));
  piece.translate(P(1, -1).normalize(lift));
  const key = fillet(piece, f);
  // optical centring: centre the ink bounds of the pair on the canvas
  const shift = P(256, 256).subtract(ring.bounds.unite(key.bounds).center);
  ring.translate(shift);
  key.translate(shift);
  return { ring, key, full: unite([ring, key]) };
}

/* ───────────── tile (squircle) ───────────── */

/**
 * A continuous-curvature rounded square, close to the platform app-icon shape: four cubic Béziers fitted to
 * the superellipse |x|^5 + |y|^5 = 1 (largest radial error 0.33 % of the half-size). x, y, size in canvas
 * units. Four curves keep the path short enough to inline anywhere.
 */
export const SQUIRCLE_K = 0.994;
export function squircle(x, y, size) {
  const a = size / 2;
  const h = SQUIRCLE_K * a;
  const S = (px, py, ix, iy, ox, oy) => new paper.Segment(P(px, py), P(ix, iy), P(ox, oy));
  return new paper.Path({
    segments: [
      S(x + a, y, -h, 0, h, 0),
      S(x + 2 * a, y + a, 0, -h, 0, h),
      S(x + a, y + 2 * a, h, 0, -h, 0),
      S(x, y + a, 0, h, 0, -h),
    ],
    closed: true,
    insert: false,
  });
}

/* ───────────── output helpers ───────────── */

/** SVG path data with coordinates rounded to 2 decimals */
export function pathData(item, matrix) {
  const it = item.clone({ insert: false });
  if (matrix) it.transform(matrix);
  return it.pathData.replace(/-?\d+\.\d+/g, (m) => String(Math.round(Number(m) * 100) / 100));
}
/** a paper matrix that scales around the canvas centre (256,256) and moves the result */
export function place(scale, cx = 256, cy = 256, from = [256, 256]) {
  return new paper.Matrix().translate(cx, cy).scale(scale).translate(-from[0], -from[1]);
}
