/**
 * Writes the OpenPassword master artwork from scripts/geometry.mjs:
 *
 *   masters/*.svg            mark, glyph, monochrome, template, app-icon, wordmark and lockup masters
 *   masters/OpenPassword.icon   the Icon Composer document (Liquid Glass app icon for iOS / iPadOS / macOS 26+)
 *
 *   node scripts/masters.mjs
 *
 * The wordmark is set in Manrope Bold (SIL Open Font License) and stored as outlines, so nothing downstream
 * needs the font. To re-set it, point BRAND_FONT at Manrope's variable TTF (github.com/sharanda/manrope);
 * without it the outlines already in masters/wordmark.svg are reused.
 */
import { existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { C, OPEN, contrast, openO, pathData, place, squircle, subtract } from "./geometry.mjs";

const require = createRequire(import.meta.url);
const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const out = path.join(root, "masters");
mkdirSync(out, { recursive: true });

const REG = openO(OPEN.regular);
const SMALL = openO(OPEN.small);

/** glyph scale (512 design units) for each use */
export const SCALE = {
  tile: 0.86, // the O on the rounded tile (web logo, favicons, desktop icons)
  tileSmall: 0.96, // the small optical size on the tile (16–32 px)
  appIcon: 0.82, // full-bleed app icon (platform applies the mask): glyph ≈ 54 % of the height
  template: 0.9,
};

const svg = (vb, body, extra = "") =>
  `<svg xmlns="http://www.w3.org/2000/svg" viewBox="${vb}"${extra}>\n${body}\n</svg>\n`;
const grad = (id, top, bottom) =>
  `<linearGradient id="${id}" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="${top}"/><stop offset="1" stop-color="${bottom}"/></linearGradient>`;

const files = {};
const tile = squircle(0, 0, 512);
const twoTone = (g, m, ring, key) => `<path d="${pathData(g.ring, m)}" fill="${ring}"/>\n<path d="${pathData(g.key, m)}" fill="${key}"/>`;

/* the logo: the rounded tile with the open O and its key */
files["mark.svg"] = svg(
  "0 0 512 512",
  `<title>OpenPassword</title>\n<defs>${grad("field", C.irisTop, C.irisBottom)}</defs>\n<path d="${pathData(tile)}" fill="url(#field)"/>\n${twoTone(REG, place(SCALE.tile), C.snow, C.mist)}`,
);
files["mark-dark.svg"] = svg(
  "0 0 512 512",
  `<title>OpenPassword</title>\n<defs>${grad("field", C.midnightTop, C.midnightBottom)}</defs>\n<path d="${pathData(tile)}" fill="url(#field)"/>\n${twoTone(REG, place(SCALE.tile), C.snow, C.irisGlow)}`,
);
/* small optical size: wider joints, one tone (the key tint would only blur at 16 px) */
files["mark-small.svg"] = svg(
  "0 0 512 512",
  `<title>OpenPassword</title>\n<defs>${grad("field", C.irisTop, C.irisBottom)}</defs>\n<path d="${pathData(tile)}" fill="url(#field)"/>\n<path d="${pathData(SMALL.full, place(SCALE.tileSmall))}" fill="${C.snow}"/>`,
);
/* monochrome: tile with the O knocked out — one path, one colour */
const monoTile = subtract(tile, REG.full.clone({ insert: false }).transform(place(SCALE.tile)));
files["mark-mono.svg"] = svg("0 0 512 512", `<title>OpenPassword</title>\n<path d="${pathData(monoTile)}" fill="${C.ink}"/>`);

/* the O alone; the viewBox is the ink bounds plus CLEAR units of clear space on every side */
export const CLEAR = 24;
const vbOf = (g) => {
  const [l, t, r, b] = ["left", "top", "right", "bottom"].map((k) => Math.round(g.full.bounds[k]));
  return [l - CLEAR, t - CLEAR, r - l + 2 * CLEAR, b - t + 2 * CLEAR].join(" ");
};
files["glyph.svg"] = svg(vbOf(REG), `<title>OpenPassword</title>\n${twoTone(REG, null, C.snow, C.mist)}`);
files["glyph-mono.svg"] = svg(vbOf(REG), `<title>OpenPassword</title>\n<path d="${pathData(REG.full)}" fill="${C.ink}"/>`);
/* the small optical size alone (notification icons, tiny monochrome uses) */
files["glyph-small-mono.svg"] = svg(vbOf(SMALL), `<title>OpenPassword</title>\n<path d="${pathData(SMALL.full)}" fill="${C.ink}"/>`);

/* template images (macOS menu bar, Safari toolbar): black + alpha, small optical size */
const tTile = squircle(24, 24, 464);
const tTileCut = subtract(tTile, SMALL.full.clone({ insert: false }).transform(place(SCALE.template)));
files["template.svg"] = svg("0 0 512 512", `<path d="${pathData(tTileCut)}" fill="#000"/>`);
files["template-glyph.svg"] = svg("0 0 512 512", `<path d="${pathData(SMALL.full, place(1.3))}" fill="#000"/>`);

/* full-bleed app icons: square, opaque, unmasked (iOS, Android, apple-touch-icon apply their own mask) */
const appIcon = (top, bottom, front, back) =>
  svg(
    "0 0 1024 1024",
    `<defs>${grad("field", top, bottom)}</defs>\n<rect width="1024" height="1024" fill="url(#field)"/>\n${twoTone(REG, place(SCALE.appIcon * 2, 512, 512), front, back)}`,
  );
files["app-icon.svg"] = appIcon(C.irisTop, C.irisBottom, C.snow, C.mist);
files["app-icon-dark.svg"] = appIcon(C.midnightTop, C.midnightBottom, C.snow, C.irisGlow);
/* iOS 18 "tinted": grayscale artwork on black; the system maps luminance to the user's tint */
files["app-icon-tinted.svg"] = svg(
  "0 0 1024 1024",
  `<rect width="1024" height="1024" fill="#000"/>\n${twoTone(REG, place(SCALE.appIcon * 2, 512, 512), "#ffffff", "#9a9a9a")}`,
);

/* macOS (pre-26) app icon: the 824 pt rounded rect on a 1024 canvas, with the platform drop shadow */
const macBody = squircle(100, 100, 824);
files["app-icon-macos.svg"] = svg(
  "0 0 1024 1024",
  `<defs>${grad("field", C.irisTop, C.irisBottom)}<filter id="shadow" x="-10%" y="-10%" width="120%" height="125%"><feDropShadow dx="0" dy="10" stdDeviation="12" flood-color="#000" flood-opacity="0.3"/></filter></defs>\n<path d="${pathData(macBody)}" fill="url(#field)" filter="url(#shadow)"/>\n${twoTone(REG, place((824 / 512) * SCALE.tile, 512, 512), C.snow, C.mist)}`,
);

/* ───────────── wordmark & lockup ───────────── */

const FONT = process.env.BRAND_FONT ?? path.join(os.homedir(), "Library/Fonts/Craft-manrope-Manrope[wght].ttf");
let word; // { d, width, capHeight, baseline } in a 1000-unit cap-height-normalised space
if (existsSync(FONT)) {
  const fontkit = require("fontkit");
  const f = fontkit.openSync(FONT).getVariation({ wght: 700 });
  const size = 1000 / (f.capHeight / f.unitsPerEm); // font size that makes the cap height 1000 units
  const scale = size / f.unitsPerEm;
  const run = f.layout("OpenPassword");
  const tracking = -0.012 * size;
  let x = 0;
  let d = "";
  for (let i = 0; i < run.glyphs.length; i++) {
    d += run.glyphs[i].path.scale(scale, -scale).translate(x + run.positions[i].xOffset * scale, 1000).toSVG();
    x += run.positions[i].xAdvance * scale + (i < run.glyphs.length - 1 ? tracking : 0);
  }
  // round coordinates
  d = d.replace(/-?\d+\.\d+/g, (m) => String(Math.round(Number(m) * 10) / 10));
  // measure the real ink bounds with paper
  const { paper } = await import("./geometry.mjs");
  const ink = new paper.CompoundPath({ pathData: d, insert: false });
  word = { d, left: Math.floor(ink.bounds.left), width: Math.ceil(ink.bounds.right), top: Math.floor(ink.bounds.top), bottom: Math.ceil(ink.bounds.bottom) };
  writeFileSync(path.join(out, "wordmark.json"), JSON.stringify({ font: "Manrope Bold (700), tracking -1.2 %", ...word }, null, 2) + "\n");
} else if (existsSync(path.join(out, "wordmark.json"))) {
  word = JSON.parse(readFileSync(path.join(out, "wordmark.json"), "utf8"));
  console.warn(`BRAND_FONT not found (${FONT}); reusing the wordmark outlines in masters/wordmark.json`);
} else throw new Error("No wordmark outlines: set BRAND_FONT to Manrope's variable TTF");

const wordVB = (pad = 0) => `${word.left - pad} ${word.top - pad} ${word.width - word.left + 2 * pad} ${word.bottom - word.top + 2 * pad}`;
files["wordmark.svg"] = svg(wordVB(), `<title>OpenPassword</title>\n<path d="${word.d}" fill="${C.ink}"/>`);
files["wordmark-light.svg"] = svg(wordVB(), `<title>OpenPassword</title>\n<path d="${word.d}" fill="${C.snow}"/>`);

/* horizontal lockup: tile height = 2.1 × cap height, gap = 0.6 × cap height, cap height centred on the tile */
const lockup = (textFill, markFile) => {
  const cap = 1000;
  const H = 2.1 * cap;
  const gap = 0.6 * cap;
  const s = H / 512;
  const textY = (H - cap) / 2; // centre the cap height on the tile
  const mark = files[markFile]
    .replace(/^<svg[^>]*>\n/, "")
    .replace(/\n<\/svg>\n$/, "")
    .replace("<title>OpenPassword</title>\n", "")
    .replace(/id="field"/g, `id="field-${markFile.replace(/\W/g, "")}"`)
    .replace(/url\(#field\)/g, `url(#field-${markFile.replace(/\W/g, "")})`);
  const width = H + gap + word.width - word.left;
  return svg(
    `0 0 ${Math.ceil(width)} ${H}`,
    `<title>OpenPassword</title>\n<g transform="scale(${s})">\n${mark}\n</g>\n<path transform="translate(${H + gap - word.left} ${textY})" d="${word.d}" fill="${textFill}"/>`,
  );
};
files["lockup-horizontal.svg"] = lockup(C.ink, "mark.svg");
files["lockup-horizontal-light.svg"] = lockup(C.snow, "mark-dark.svg");
files["lockup-horizontal-mono.svg"] = lockup(C.ink, "mark-mono.svg");

for (const [name, body] of Object.entries(files)) writeFileSync(path.join(out, name), body);

/* compact 64-unit path data for inlining the logo in code (React components, emails, printable pages) */
{
  const { paper } = await import("./geometry.mjs");
  const k = (p, m) => {
    const it = p.clone({ insert: false });
    if (m) it.transform(m);
    it.transform(new paper.Matrix().scale(1 / 8, new paper.Point(0, 0)));
    return it.pathData.replace(/-?\d+\.\d+/g, (v) => String(Math.round(Number(v) * 100) / 100));
  };
  const code = {
    viewBox: "0 0 64 64",
    colors: { fieldTop: C.irisTop, fieldBottom: C.irisBottom, ring: C.snow, key: C.mist, darkTop: C.midnightTop, darkBottom: C.midnightBottom, darkKey: C.irisGlow },
    tile: k(squircle(0, 0, 512)),
    ring: k(REG.ring, place(SCALE.tile)),
    key: k(REG.key, place(SCALE.tile)),
    small: k(SMALL.full, place(SCALE.tileSmall)),
    note: "tile = rounded square (fill a vertical fieldTop→fieldBottom gradient); ring + key = the regular mark (ring and key colours); small = the one-tone mark for ≤ 24 px",
  };
  writeFileSync(path.join(out, "logo-64.json"), JSON.stringify(code, null, 2) + "\n");
}


/* ───────────── Icon Composer document ───────────── */

const icon = path.join(out, "OpenPassword.icon");
rmSync(icon, { recursive: true, force: true });
mkdirSync(path.join(icon, "Assets"), { recursive: true });
const layer = (p, fill) =>
  svg("0 0 1024 1024", `<path d="${pathData(p, place(SCALE.appIcon * 2, 512, 512))}" fill="${fill}"/>`, ' width="1024" height="1024"');
// back to front: the ring, then the key drawn out of it
writeFileSync(path.join(icon, "Assets/1-ring.svg"), layer(REG.ring, C.snow));
writeFileSync(path.join(icon, "Assets/2-key.svg"), layer(REG.key, C.mist));
const srgb = (hex, a = 1) =>
  `extended-srgb:${[1, 3, 5].map((i) => (parseInt(hex.slice(i, i + 2), 16) / 255).toFixed(5)).join(",")},${a.toFixed(5)}`;
const vertical = (top, bottom) => ({
  "linear-gradient": [srgb(top), srgb(bottom)],
  orientation: { start: { x: 0.5, y: 0 }, stop: { x: 0.5, y: 1 } },
});
const iconJson = {
  // the background: iris in light, midnight in dark (Icon Composer only honours a dark background when the
  // default lives in fill-specializations too, not in "fill")
  "fill-specializations": [{ value: vertical(C.irisTop, C.irisBottom) }, { appearance: "dark", value: vertical(C.midnightTop, C.midnightBottom) }],
  groups: [
    {
      name: "Key",
      layers: [
        {
          "image-name": "2-key.svg",
          name: "2-key",
          glass: true,
          "fill-specializations": [{ appearance: "dark", value: { solid: srgb(C.irisGlow) } }],
        },
      ],
      shadow: { kind: "neutral", opacity: 0.5 },
      translucency: { enabled: true, value: 0.3 },
      specular: true,
      lighting: "individual",
    },
    {
      name: "Ring",
      layers: [
        {
          "image-name": "1-ring.svg",
          name: "1-ring",
          glass: true,
          // without this the system recolours the ring blue in dark; keep it snow like mark-dark.svg
          "fill-specializations": [{ appearance: "dark", value: { solid: srgb(C.snow) } }],
        },
      ],
      shadow: { kind: "neutral", opacity: 0.45 },
      translucency: { enabled: true, value: 0.3 },
      specular: true,
      lighting: "individual",
    },
  ],
  "supported-platforms": { squares: "shared" },
};
writeFileSync(path.join(icon, "icon.json"), JSON.stringify(iconJson, null, 2) + "\n");

/* ───────────── checks ───────────── */
const checks = {
  "snow on iris (top)": contrast(C.snow, C.irisTop),
  "snow on iris (bottom)": contrast(C.snow, C.irisBottom),
  "mist on iris (bottom)": contrast(C.mist, C.irisBottom),
  "snow on midnight": contrast(C.snow, C.midnightTop),
  "iris glow on midnight": contrast(C.irisGlow, C.midnightBottom),
  "iris (flat) on white": contrast(C.iris, "#ffffff"),
  "ink on white": contrast(C.ink, "#ffffff"),
};
for (const [k, v] of Object.entries(checks)) {
  const floor = k.startsWith("iris glow") || k.startsWith("mist") ? 3 : 4.5;
  console.log(`${v >= floor ? "ok  " : "FAIL"} ${k}: ${v.toFixed(2)} (floor ${floor})`);
}
console.log(`wrote ${Object.keys(files).length} masters + OpenPassword.icon → ${path.relative(process.cwd(), out) || out}`);
