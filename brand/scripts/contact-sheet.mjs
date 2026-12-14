/**
 * Renders brand/contact-sheet.png: the lockups, the palette, every exported icon at its real pixel size on
 * light and dark backgrounds (with 4× zooms of the small ones), the template images on menu bars, and the
 * Liquid Glass renditions. Run after export.mjs.
 *
 *   node scripts/contact-sheet.mjs
 */
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { C, PALETTE } from "./geometry.mjs";

const require = createRequire(import.meta.url);
const sharp = require("sharp");
const { Resvg } = require("@resvg/resvg-js");

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const X = (rel) => path.join(root, "export", rel);
const M = (rel) => path.join(root, "masters", rel);

const W = 2400;
const LIGHT = "#f4f4f7";
const DARK = "#17181d";
const FONT = `font-family="Helvetica Neue, Helvetica, Arial, sans-serif"`;
let y = 0;
const parts = [];

const b64 = (buf) => `data:image/png;base64,${Buffer.from(buf).toString("base64")}`;
async function img(file, x, yy, { w, h, zoom = 1 } = {}) {
  let buf = readFileSync(file);
  const meta = await sharp(buf).metadata();
  if (zoom !== 1) buf = await sharp(buf).resize(meta.width * zoom, meta.height * zoom, { kernel: "nearest" }).png().toBuffer();
  const iw = w ?? meta.width * zoom;
  const ih = h ?? (meta.height * zoom * iw) / (meta.width * zoom);
  parts.push(`<image x="${x}" y="${yy}" width="${iw}" height="${ih}" href="${b64(buf)}"/>`);
  return { w: iw, h: ih };
}
const svgImg = (file, x, yy, w, h) => {
  const s = readFileSync(file, "utf8");
  parts.push(`<image x="${x}" y="${yy}" width="${w}" height="${h}" href="data:image/svg+xml;base64,${Buffer.from(s).toString("base64")}"/>`);
};
const text = (x, yy, s, { size = 15, fill = "#55565f", weight = 400, anchor = "start" } = {}) =>
  parts.push(`<text x="${x}" y="${yy}" ${FONT} font-size="${size}" font-weight="${weight}" fill="${fill}" text-anchor="${anchor}">${s.replace(/&/g, "&amp;").replace(/</g, "&lt;")}</text>`);
const rect = (x, yy, w, h, fill, rx = 0) => parts.push(`<rect x="${x}" y="${yy}" width="${w}" height="${h}" rx="${rx}" fill="${fill}"/>`);
function section(title, sub) {
  y += 56;
  text(60, y, title, { size: 26, fill: C.ink, weight: 700 });
  if (sub) text(60, y + 26, sub, { size: 15 });
  y += sub ? 50 : 28;
}

/* ── header: lockups on light and dark ── */
rect(0, 0, W / 2, 300, LIGHT);
rect(W / 2, 0, W / 2, 300, DARK);
const aspect = (f) => {
  const [, , vw, vh] = readFileSync(f, "utf8").match(/viewBox="([^"]+)"/)[1].split(" ").map(Number);
  return vh / vw;
};
svgImg(M("lockup-horizontal.svg"), 120, 150 - 350 * aspect(M("lockup-horizontal.svg")), 700, 700 * aspect(M("lockup-horizontal.svg")));
svgImg(M("lockup-horizontal-light.svg"), W / 2 + 120, 150 - 350 * aspect(M("lockup-horizontal.svg")), 700, 700 * aspect(M("lockup-horizontal-light.svg")));
text(60, 270, "OpenPassword — brand mark “the Open Key”: an O with one piece, cut from the ring itself, drawn part of the way out", { size: 15 });
y = 300;

/* ── masters ── */
rect(0, y, W, 330, "#ffffff");
section("Masters", "brand/masters/*.svg");
let x = 60;
for (const [f, bg] of [
  ["mark.svg", LIGHT],
  ["mark-dark.svg", LIGHT],
  ["mark-small.svg", LIGHT],
  ["mark-mono.svg", LIGHT],
  ["glyph.svg", C.iris],
  ["glyph-mono.svg", LIGHT],
  ["template-glyph.svg", LIGHT],
  ["app-icon.svg", LIGHT],
  ["app-icon-dark.svg", LIGHT],
  ["app-icon-tinted.svg", LIGHT],
]) {
  rect(x, y, 180, 180, bg, 12);
  const s = readFileSync(M(f), "utf8");
  const [, , vw, vh] = s.match(/viewBox="([^"]+)"/)[1].split(" ").map(Number);
  const h = 140;
  const w = (h * vw) / vh;
  svgImg(M(f), x + (180 - w) / 2, y + 20, w, h);
  text(x + 90, y + 204, f, { size: 13, anchor: "middle" });
  x += 220;
}
y += 230;

/* ── palette ── */
section("Palette", "OKLCH is the definition, hex is derived (scripts/geometry.mjs)");
x = 60;
for (const [k, v] of Object.entries(PALETTE)) {
  rect(x, y, 250, 110, C[k], 14);
  if (k === "snow") parts.push(`<rect x="${x + 0.5}" y="${y + 0.5}" width="249" height="109" rx="14" fill="none" stroke="#d8d8de"/>`);
  text(x, y + 136, k, { size: 16, fill: C.ink, weight: 700 });
  text(x, y + 158, `${C[k].toUpperCase()}  ·  oklch(${v.oklch.join(" ")})`, { size: 13 });
  x += 285;
}
y += 180;

/* ── tiles at every size, light + dark ── */
section("Every size, actual pixels", "≤ 32 px uses the small optical size (wider joints, one tone); 48 px and up the regular two-tone mark. Zooms are 4× nearest-neighbour.");
const sizes = [
  ["extension/icon-16.png", 16],
  ["desktop/linux/icons/22x22.png", 22],
  ["desktop/linux/icons/24x24.png", 24],
  ["extension/icon-32.png", 32],
  ["extension/icon-48.png", 48],
  ["desktop/linux/icons/64x64.png", 64],
  ["desktop/linux/icons/96x96.png", 96],
  ["extension/icon-128.png", 128],
  ["web/icon-192.png", 192],
  ["desktop/linux/icons/256x256.png", 256],
];
for (const bg of [LIGHT, DARK]) {
  rect(0, y, W, 330, bg);
  x = 60;
  for (const [f, s] of sizes) {
    await img(X(f), x, y + 30 + (256 - s));
    text(x, y + 320, `${s}`, { size: 13, fill: bg === LIGHT ? "#55565f" : "#a0a1aa" });
    x += s + 40;
  }
  for (const [f, s] of [["extension/icon-16.png", 16], ["extension/icon-32.png", 32]]) {
    await img(X(f), x, y + 30 + (256 - s * 4) / 2, { zoom: 4 });
    text(x, y + 320, `${s} @4×`, { size: 13, fill: bg === LIGHT ? "#55565f" : "#a0a1aa" });
    x += s * 4 + 40;
  }
  y += 330;
}

/* ── in context: browser tab, toolbar, menu bar, tray ── */
section("In context", "favicon in a tab, extension toolbar, macOS menu bar (template), Windows tray, Android notification");
for (const [bg, fg, tab] of [[LIGHT, "#1b1b1d", "#ffffff"], [DARK, "#f2f2f2", "#2a2b31"]]) {
  rect(0, y, W, 120, bg);
  // tab
  rect(60, y + 30, 300, 40, tab, 10);
  svgImg(X("web/icon.svg"), 74, y + 42, 16, 16);
  text(100, y + 56, "OpenPassword — Vault", { size: 14, fill: fg });
  // extension toolbar
  rect(400, y + 30, 160, 40, tab, 20);
  await img(X("extension/icon-16.png"), 418, y + 42);
  const tb = await sharp(readFileSync(X("extension/toolbar-32.png"))).composite([{ input: { create: { width: 32, height: 32, channels: 4, background: bg === LIGHT ? "#000000b0" : "#ffffffd0" } }, blend: "in" }]).png().toBuffer();
  parts.push(`<image x="450" y="${y + 42}" width="16" height="16" href="${b64(tb)}"/>`);
  text(480, y + 56, "toolbar", { size: 13, fill: fg });
  // menu bar
  rect(600, y + 30, 560, 26, bg === LIGHT ? "#e6e6ea" : "#1f2026");
  const tmpl = readFileSync(X("desktop/macos/trayTemplate@2x.png"));
  const tinted = await sharp(tmpl).composite([{ input: { create: { width: 32, height: 32, channels: 4, background: bg === LIGHT ? "#000000e0" : "#ffffffe8" } }, blend: "in" }]).png().toBuffer();
  parts.push(`<image x="${1000}" y="${y + 35}" width="16" height="16" href="${b64(tinted)}"/>`);
  text(1030, y + 48, "Sun 14 Dec  09:41", { size: 13, fill: fg });
  text(620, y + 48, "menu bar", { size: 13, fill: fg });
  // tray
  rect(1200, y + 30, 220, 40, bg === LIGHT ? "#dcdde3" : "#202127", 6);
  await img(X("desktop/linux/tray.png"), 1216, y + 34);
  text(1260, y + 56, "tray (32 px)", { size: 13, fill: fg });
  // notification (Android status bar: white on dark only)
  if (bg === DARK) {
    rect(1460, y + 30, 260, 40, "#000000", 20);
    await img(X("mobile/android/res/drawable-xhdpi/ic_stat_openpassword.png"), 1478, y + 37, { w: 26 });
    text(1530, y + 56, "notification", { size: 13, fill: "#ddd" });
  }
  y += 120;
}

/* ── app icons per platform ── */
section("Platform app icons", "Apple: Icon Composer document rendered by ictool (Liquid Glass) · macOS classic grid (.icns) · Android adaptive · Windows / Linux tiles");
rect(0, y, W, 520, "#e9eaf0");
x = 60;
const glass = ["Default", "Dark", "TintedLight", "TintedDark", "ClearLight", "ClearDark"];
for (const r of glass) {
  const f = X(`mobile/ios/preview/${r}.png`);
  if (!existsSync(f)) continue;
  await img(f, x, y + 30, { w: 180 });
  text(x + 90, y + 236, `iOS ${r}`, { size: 13, anchor: "middle" });
  x += 210;
}
await img(X("desktop/macos/OpenPassword.iconset/icon_256x256.png"), x + 20, y + 10, { w: 220 });
text(x + 130, y + 236, "macOS (classic grid)", { size: 13, anchor: "middle" });
x += 280;
await img(X("safari/AppIcon.appiconset/mac-icon-128@1x.png"), x, y + 60);
text(x + 64, y + 236, "Safari app 128", { size: 13, anchor: "middle" });

// Android masks
let ax = 60;
const ay = y + 280;
const fgPng = readFileSync(X("mobile/android/res/mipmap-xxxhdpi/ic_launcher_foreground.png"));
const bgPng = readFileSync(X("mobile/android/res/mipmap-xxxhdpi/ic_launcher_background.png"));
const monoPng = readFileSync(X("mobile/android/res/mipmap-xxxhdpi/ic_launcher_monochrome.png"));
for (const [label, shape, layers] of [
  ["adaptive · circle", "circle", [bgPng, fgPng]],
  ["adaptive · squircle", "squircle", [bgPng, fgPng]],
  ["themed (monochrome)", "circle", ["themed", monoPng]],
]) {
  const S = 432;
  let base = layers[0] === "themed" ? await sharp({ create: { width: S, height: S, channels: 4, background: "#d9e2ff" } }).png().toBuffer() : layers[0];
  const fgL = layers[0] === "themed" ? await sharp(layers[1]).composite([{ input: { create: { width: S, height: S, channels: 4, background: "#1d3a8a" } }, blend: "in" }]).png().toBuffer() : layers[1];
  let comp = await sharp(base).composite([{ input: fgL }]).png().toBuffer();
  // visible area: the middle 72/108
  comp = await sharp(comp).extract({ left: 72, top: 72, width: 288, height: 288 }).png().toBuffer();
  const mask = shape === "circle" ? `<svg width="288" height="288"><circle cx="144" cy="144" r="144"/></svg>` : `<svg width="288" height="288"><rect width="288" height="288" rx="80"/></svg>`;
  comp = await sharp(comp).composite([{ input: Buffer.from(mask), blend: "dest-in" }]).png().toBuffer();
  parts.push(`<image x="${ax}" y="${ay}" width="180" height="180" href="${b64(comp)}"/>`);
  text(ax + 90, ay + 206, label, { size: 13, anchor: "middle" });
  ax += 230;
}
await img(X("mobile/android/res/mipmap-xxxhdpi/ic_launcher.png"), ax, ay + 6, { w: 168 });
text(ax + 84, ay + 206, "legacy launcher", { size: 13, anchor: "middle" });
ax += 230;
await img(X("mobile/android/res/mipmap-xxxhdpi/ic_launcher_round.png"), ax, ay + 6, { w: 168 });
text(ax + 84, ay + 206, "legacy round", { size: 13, anchor: "middle" });
ax += 230;
await img(X("desktop/windows/../icon-1024.png"), ax, ay, { w: 180 });
text(ax + 90, ay + 206, "Windows / Linux 256+", { size: 13, anchor: "middle" });
ax += 230;
await img(X("mobile/android/expo/splash-icon.png"), ax + 10, ay + 10, { w: 160 }).then(() => {});
parts.splice(parts.length - 1, 0, `<rect x="${ax}" y="${ay}" width="180" height="180" rx="16" fill="${C.iris}"/>`);
text(ax + 90, ay + 206, "splash (glyph on iris)", { size: 13, anchor: "middle" });
y += 520;

y += 40;
const H = y;
const svg = `<svg xmlns="http://www.w3.org/2000/svg" width="${W}" height="${H}" viewBox="0 0 ${W} ${H}"><rect width="${W}" height="${H}" fill="#ffffff"/>${parts.join("\n")}</svg>`;
const out = new Resvg(svg, { font: { loadSystemFonts: true, defaultFontFamily: "Helvetica Neue" }, fitTo: { mode: "width", value: W } }).render().asPng();
writeFileSync(path.join(root, "contact-sheet.png"), await sharp(out).png({ compressionLevel: 9 }).toBuffer());
console.log(`contact sheet → ${path.join(root, "contact-sheet.png")} (${W}×${H})`);
