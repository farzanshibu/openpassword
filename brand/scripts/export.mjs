/**
 * Exports every platform's icons from the master SVGs in ../masters into ../export.
 *
 *   node scripts/export.mjs            everything
 *   node scripts/export.mjs web desktop  only some platforms (web, extension, safari, desktop, mobile)
 *
 * Rasterising is done with resvg (exact SVG rendering at each target size) and sharp (compositing / PNG).
 * On macOS with Xcode 26+ the Apple artwork comes from the Icon Composer document itself: `ictool` renders
 * the Liquid Glass icon and `actool` compiles it; `iconutil` builds the .icns. Elsewhere those steps fall
 * back to the flat masters (and say so).
 */
import { execFileSync } from "node:child_process";
import { cpSync, existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { C } from "./geometry.mjs";
import { encodeIco } from "./lib/ico.mjs";

const require = createRequire(import.meta.url);
const sharp = require("sharp");
const { Resvg } = require("@resvg/resvg-js");

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const M = path.join(root, "masters");
const OUT = path.join(root, "export");
const only = process.argv.slice(2);
const want = (p) => only.length === 0 || only.includes(p);

/* ───────────── helpers ───────────── */

const master = (name) => readFileSync(path.join(M, name), "utf8");
const write = (rel, data) => {
  const f = path.join(OUT, rel);
  mkdirSync(path.dirname(f), { recursive: true });
  writeFileSync(f, data);
  return f;
};
const copy = (from, rel) => {
  const f = path.join(OUT, rel);
  rmSync(f, { recursive: true, force: true });
  mkdirSync(path.dirname(f), { recursive: true });
  cpSync(from, f, { recursive: true });
};

/** SVG string → PNG buffer at width × height (fitted by width; the height must agree) */
function png(svg, width, height = width) {
  const img = new Resvg(svg, { fitTo: { mode: "width", value: width }, font: { loadSystemFonts: false } }).render();
  if (img.height !== height) throw new Error(`expected ${width}×${height}, rendered ${img.width}×${img.height}`);
  return img.asPng();
}

const vbOf = (svg) => svg.match(/viewBox="([^"]+)"/)[1].split(/\s+/).map(Number);
const innerOf = (svg) => svg.replace(/^<svg[^>]*>\n?/, "").replace(/<\/svg>\s*$/, "").replace(/<title>[^<]*<\/title>\n?/, "");
const CLEAR = 24; // the glyph masters' clear space (see masters.mjs)

/**
 * A canvas (W×H) holding a master at rect [x, y, w, h], with an optional background and a fill override
 * (for monochrome / white-on-transparent versions).
 */
function compose({ W, H = W, bg, items }) {
  let body = "";
  let n = 0;
  for (const it of items) {
    let src = it.svg;
    let [vx, vy, vw, vh] = vbOf(src);
    if (it.tight) [vx, vy, vw, vh] = [vx + CLEAR, vy + CLEAR, vw - 2 * CLEAR, vh - 2 * CLEAR];
    let inner = innerOf(src).replace(/id="([^"]+)"/g, `id="$1-${n}"`).replace(/url\(#([^)]+)\)/g, `url(#$1-${n})`);
    if (it.fill) inner = inner.replace(/fill="#[0-9a-fA-F]{3,8}"/g, `fill="${it.fill}"`);
    body += `<svg x="${it.x}" y="${it.y}" width="${it.w}" height="${it.h}" viewBox="${vx} ${vy} ${vw} ${vh}" preserveAspectRatio="xMidYMid meet">${inner}</svg>`;
    n++;
  }
  const back = bg ? (bg.startsWith("<") ? bg : `<rect width="${W}" height="${H}" fill="${bg}"/>`) : "";
  return `<svg xmlns="http://www.w3.org/2000/svg" width="${W}" height="${H}" viewBox="0 0 ${W} ${H}">${back}${body}</svg>`;
}
/** fits a tight glyph (aspect gw:gh) so its height is `frac` of a canvas of `size`, optically centred */
function glyphRect(svg, size, frac) {
  const [, , vw, vh] = vbOf(svg);
  const gw = vw - 2 * CLEAR;
  const gh = vh - 2 * CLEAR;
  const h = size * frac;
  const w = (h * gw) / gh;
  return { x: (size - w) / 2, y: (size - h) / 2, w, h, tight: true };
}
const verticalGradient = (W, H, top, bottom) =>
  `<defs><linearGradient id="bgfield" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="${top}"/><stop offset="1" stop-color="${bottom}"/></linearGradient></defs><rect width="${W}" height="${H}" fill="url(#bgfield)"/>`;

/** a square master at `size`, inset by `pad` (fraction of the size) on every side */
function tilePng(name, size, pad = 0) {
  const p = size * pad;
  return png(compose({ W: size, items: [{ svg: master(name), x: p, y: p, w: size - 2 * p, h: size - 2 * p }] }), size);
}
/** the right optical size for a tile of `px` pixels */
const tileFor = (px) => (px <= 32 ? "mark-small.svg" : "mark.svg");

/** strips the alpha channel (App Store / iOS icons must be opaque) */
const opaque = (buf) => sharp(buf).flatten({ background: "#000000" }).removeAlpha().png().toBuffer();

function haveTool(cmd) {
  try {
    execFileSync("/usr/bin/which", [cmd], { stdio: "ignore" });
    return true;
  } catch {
    return false;
  }
}
const ICTOOL = (() => {
  if (process.platform !== "darwin") return null;
  try {
    const dev = execFileSync("xcode-select", ["-p"], { encoding: "utf8" }).trim(); // …/Xcode.app/Contents/Developer
    const t = path.join(dev, "../Applications/Icon Composer.app/Contents/Executables/ictool");
    return existsSync(t) ? t : null;
  } catch {
    return null;
  }
})();
const scratch = path.join(os.tmpdir(), `openpassword-brand-${process.pid}`);
mkdirSync(scratch, { recursive: true });

/** Liquid Glass rendering of the Icon Composer document (null when ictool is unavailable) */
function ictool(platform, rendition, size) {
  if (!ICTOOL) return null;
  const f = path.join(scratch, `${platform}-${rendition}-${size}.png`);
  execFileSync(ICTOOL, [path.join(M, "OpenPassword.icon"), "--export-image", "--output-file", f, "--platform", platform, "--rendition", rendition, "--width", String(size), "--height", String(size), "--scale", "1"], { stdio: "ignore" });
  return readFileSync(f);
}

/**
 * macOS app icon in the classic grid (an 824-unit body on a 1024 canvas, with the system drop shadow), for
 * .icns / asset catalogs used where the Icon Composer document isn't (macOS 12–15). The body is Apple's
 * own Liquid Glass rendering of OpenPassword.icon when ictool is available; 16–32 px use the small optical size.
 */
let macBody1024;
async function macLegacy(size) {
  if (size <= 32) {
    // small optical size, flat, in the same grid
    const b = Math.round((size * 824) / 1024);
    const o = Math.round((size - b) / 2);
    const body = png(compose({ W: b, items: [{ svg: master("mark-small.svg"), x: 0, y: 0, w: b, h: b }] }), b);
    return sharp({ create: { width: size, height: size, channels: 4, background: { r: 0, g: 0, b: 0, alpha: 0 } } })
      .composite([{ input: body, left: o, top: o }])
      .png()
      .toBuffer();
  }
  macBody1024 ??= ictool("macOS", "Default", 1024);
  if (!macBody1024) return png(master("app-icon-macos.svg"), size);
  const S = 1024;
  const body = await sharp(macBody1024).resize(824, 824, { kernel: "lanczos3" }).png().toBuffer();
  // system-style shadow: the body's alpha, blurred, offset down, 30 % black
  const alpha = await sharp(body).extractChannel("alpha").toBuffer();
  const shadow = await sharp({ create: { width: 824, height: 824, channels: 3, background: "#000000" } })
    .joinChannel(alpha)
    .png()
    .toBuffer();
  const shadowBig = await sharp({ create: { width: S, height: S, channels: 4, background: { r: 0, g: 0, b: 0, alpha: 0 } } })
    .composite([{ input: shadow, left: 100, top: 110 }])
    .blur(12)
    .linear([1, 1, 1, 0.3], [0, 0, 0, 0])
    .png()
    .toBuffer();
  const full = await sharp(shadowBig).composite([{ input: body, left: 100, top: 100 }]).png().toBuffer();
  return size === S ? full : sharp(full).resize(size, size, { kernel: "lanczos3" }).png().toBuffer();
}

/** macOS .iconset + .icns (iconutil) */
async function icns(dirRel, name) {
  const set = path.join(OUT, dirRel, `${name}.iconset`);
  rmSync(set, { recursive: true, force: true });
  mkdirSync(set, { recursive: true });
  for (const pt of [16, 32, 128, 256, 512]) {
    writeFileSync(path.join(set, `icon_${pt}x${pt}.png`), await macLegacy(pt));
    writeFileSync(path.join(set, `icon_${pt}x${pt}@2x.png`), await macLegacy(pt * 2));
  }
  if (haveTool("iconutil")) execFileSync("iconutil", ["-c", "icns", set, "-o", path.join(OUT, dirRel, `${name}.icns`)]);
  else console.warn("iconutil not found: wrote the .iconset only");
}

async function ico(rel, sizes, pick) {
  const images = [];
  for (const s of sizes) images.push({ size: s, png: await pick(s) });
  return write(rel, await encodeIco(images));
}

const log = (...a) => console.log(...a);

/* ───────────── web ───────────── */
if (want("web")) {
  await ico("web/favicon.ico", [16, 32, 48], (s) => tilePng(tileFor(s), s));
  write("web/icon.svg", master("mark-small.svg"));
  write("web/apple-touch-icon.png", await opaque(png(master("app-icon.svg"), 180)));
  for (const s of [192, 512]) {
    write(`web/icon-${s}.png`, tilePng("mark.svg", s));
    // maskable: full-bleed field, the O inside the 80 % safe circle
    write(`web/icon-maskable-${s}.png`, await opaque(png(master("app-icon.svg"), s)));
  }
  write(
    "web/manifest.webmanifest",
    JSON.stringify(
      {
        name: "OpenPassword",
        short_name: "OpenPassword",
        start_url: "/app",
        display: "standalone",
        background_color: "#101010",
        theme_color: "#101010",
        icons: [
          { src: "/icons/icon-192.png", sizes: "192x192", type: "image/png", purpose: "any" },
          { src: "/icons/icon-512.png", sizes: "512x512", type: "image/png", purpose: "any" },
          { src: "/icons/icon-maskable-192.png", sizes: "192x192", type: "image/png", purpose: "maskable" },
          { src: "/icons/icon-maskable-512.png", sizes: "512x512", type: "image/png", purpose: "maskable" },
        ],
      },
      null,
      2,
    ) + "\n",
  );
  log("web ✓");
}

/* ───────────── browser extension ───────────── */
if (want("extension")) {
  for (const s of [16, 32, 48]) write(`extension/icon-${s}.png`, tilePng(tileFor(s), s));
  // Chrome Web Store: 128 × 128 with the artwork in the central 96 × 96
  write("extension/icon-128.png", tilePng("mark.svg", 128, 16 / 128));
  // toolbar template (black + alpha): Safari draws toolbar items from the alpha channel only
  for (const s of [16, 32]) write(`extension/toolbar-${s}.png`, png(master("template-glyph.svg"), s));
  log("extension ✓");
}

/* ───────────── Safari (macOS container app) ───────────── */
if (want("safari")) {
  const set = "safari/AppIcon.appiconset";
  const images = [];
  for (const pt of [16, 32, 128, 256, 512]) {
    for (const sc of [1, 2]) {
      const file = `mac-icon-${pt}@${sc}x.png`;
      write(`${set}/${file}`, await macLegacy(pt * sc));
      images.push({ size: `${pt}x${pt}`, idiom: "mac", filename: file, scale: `${sc}x` });
    }
  }
  write(`${set}/Contents.json`, JSON.stringify({ images, info: { version: 1, author: "xcode" } }, null, 2) + "\n");
  copy(path.join(M, "OpenPassword.icon"), "safari/AppIcon.icon");
  write("safari/Icon.png", await macLegacy(256)); // the container app's welcome page (shown at 128 pt)
  for (const s of [16, 32]) write(`safari/toolbar-template-${s}.png`, png(master("template-glyph.svg"), s));
  log(`safari ✓${ICTOOL ? "" : " (flat fallback: ictool unavailable)"}`);
}

/* ───────────── desktop ───────────── */
if (want("desktop")) {
  // macOS: the Icon Composer document (electron-builder compiles it with actool) + a classic .icns
  copy(path.join(M, "OpenPassword.icon"), "desktop/macos/OpenPassword.icon");
  await icns("desktop/macos", "OpenPassword");
  write("desktop/macos/trayTemplate.png", png(master("template-glyph.svg"), 16));
  write("desktop/macos/trayTemplate@2x.png", png(master("template-glyph.svg"), 32));
  // Windows: app icon 16–256, tray icon 16–64
  await ico("desktop/windows/OpenPassword.ico", [16, 20, 24, 32, 40, 48, 64, 96, 128, 256], (s) => tilePng(tileFor(s), s, s >= 48 ? 1 / 32 : 0));
  await ico("desktop/windows/tray.ico", [16, 20, 24, 32, 40, 48, 64], (s) => tilePng(tileFor(s), s));
  // Linux: hicolor sizes (electron-builder takes the directory), tray
  for (const s of [16, 22, 24, 32, 48, 64, 96, 128, 256, 512, 1024]) write(`desktop/linux/icons/${s}x${s}.png`, tilePng(tileFor(s), s, s >= 48 ? 1 / 32 : 0));
  write("desktop/linux/tray.png", tilePng("mark-small.svg", 32));
  write("desktop/linux/tray@2x.png", tilePng("mark-small.svg", 64));
  write("desktop/icon-1024.png", tilePng("mark.svg", 1024, 1 / 32));
  log(`desktop ✓${ICTOOL ? "" : " (flat macOS fallback: ictool unavailable)"}`);
}

/* ───────────── mobile (handed over, not integrated: see export/mobile/README.md) ───────────── */
if (want("mobile")) {
  // iOS 18-style app icon set (any / dark / tinted) — iOS 26+ uses the Icon Composer document instead
  write("mobile/ios/icon-1024.png", await opaque(png(master("app-icon.svg"), 1024)));
  write("mobile/ios/icon-1024-dark.png", await opaque(png(master("app-icon-dark.svg"), 1024)));
  write("mobile/ios/icon-1024-tinted.png", await opaque(png(master("app-icon-tinted.svg"), 1024)));
  copy(path.join(M, "OpenPassword.icon"), "mobile/ios/OpenPassword.icon");
  if (ICTOOL) {
    for (const r of ["Default", "Dark", "TintedLight", "TintedDark", "ClearLight", "ClearDark"]) write(`mobile/ios/preview/${r}.png`, ictool("iOS", r, 512));
  }

  // Android adaptive icon (108 dp canvas; the 2 stays inside the 66 dp safe circle)
  const glyph = master("glyph.svg");
  const fg = (W, fill) => compose({ W, items: [{ svg: glyph, ...glyphRect(glyph, W, 0.4), fill }] });
  const bgSvg = (W) => `<svg xmlns="http://www.w3.org/2000/svg" width="${W}" height="${W}">${verticalGradient(W, W, C.irisTop, C.irisBottom)}</svg>`;
  write("mobile/android/expo/android-icon-foreground.png", png(fg(1024), 1024));
  write("mobile/android/expo/android-icon-background.png", png(bgSvg(1024), 1024));
  write("mobile/android/expo/android-icon-monochrome.png", png(fg(1024, "#ffffff"), 1024));
  write("mobile/android/expo/icon.png", await opaque(png(master("app-icon.svg"), 1024)));
  write("mobile/android/expo/splash-icon.png", png(compose({ W: 1024, items: [{ svg: glyph, ...glyphRect(glyph, 1024, 0.86) }] }), 1024));
  write("mobile/android/expo/splash-mark.png", tilePng("mark.svg", 1024));
  write("mobile/android/expo/favicon.png", tilePng("mark.svg", 48));
  const small = master("glyph-small-mono.svg");
  write("mobile/android/expo/notification-icon.png", png(compose({ W: 96, items: [{ svg: small, ...glyphRect(small, 96, 0.8), fill: "#ffffff" }] }), 96));
  write("mobile/android/play-store-512.png", await opaque(png(master("app-icon.svg"), 512)));

  // native res/ (for a bare / prebuilt project)
  const dens = { mdpi: 1, hdpi: 1.5, xhdpi: 2, xxhdpi: 3, xxxhdpi: 4 };
  const circle = (W) => `<svg xmlns="http://www.w3.org/2000/svg" width="${W}" height="${W}"><defs><clipPath id="c"><circle cx="${W / 2}" cy="${W / 2}" r="${W / 2}"/></clipPath></defs><g clip-path="url(#c)">${verticalGradient(W, W, C.irisTop, C.irisBottom)}</g></svg>`;
  for (const [d, k] of Object.entries(dens)) {
    const L = Math.round(108 * k);
    const I = Math.round(48 * k);
    const N = Math.round(24 * k);
    write(`mobile/android/res/mipmap-${d}/ic_launcher_foreground.png`, png(fg(L), L));
    write(`mobile/android/res/mipmap-${d}/ic_launcher_background.png`, png(bgSvg(L), L));
    write(`mobile/android/res/mipmap-${d}/ic_launcher_monochrome.png`, png(fg(L, "#ffffff"), L));
    // legacy (pre-Android 8) launcher icons: the tile, and a round variant
    write(`mobile/android/res/mipmap-${d}/ic_launcher.png`, tilePng("mark.svg", I, 1 / 24));
    const roundSvg = compose({ W: I, bg: circle(I).replace(/^<svg[^>]*>/, "").replace(/<\/svg>$/, ""), items: [{ svg: glyph, ...glyphRect(glyph, I, 0.5) }] });
    write(`mobile/android/res/mipmap-${d}/ic_launcher_round.png`, png(roundSvg, I));
    write(`mobile/android/res/drawable-${d}/ic_stat_openpassword.png`, png(compose({ W: N, items: [{ svg: small, ...glyphRect(small, N, 20 / 24), fill: "#ffffff" }] }), N));
  }
  const adaptive = `<?xml version="1.0" encoding="utf-8"?>
<adaptive-icon xmlns:android="http://schemas.android.com/apk/res/android">
    <background android:drawable="@mipmap/ic_launcher_background" />
    <foreground android:drawable="@mipmap/ic_launcher_foreground" />
    <monochrome android:drawable="@mipmap/ic_launcher_monochrome" />
</adaptive-icon>
`;
  write("mobile/android/res/mipmap-anydpi-v26/ic_launcher.xml", adaptive);
  write("mobile/android/res/mipmap-anydpi-v26/ic_launcher_round.xml", adaptive);
  write("mobile/android/res/values/ic_launcher_background.xml", `<?xml version="1.0" encoding="utf-8"?>\n<resources>\n    <color name="ic_launcher_background">${C.iris.toUpperCase()}</color>\n</resources>\n`);
  log("mobile ✓");
}

rmSync(scratch, { recursive: true, force: true });
log(`exported → ${path.relative(process.cwd(), OUT) || OUT}`);
