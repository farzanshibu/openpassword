/**
 * Installs the desktop app's icons from the brand exports (brand/export, generated from brand/masters).
 * `npm run icons` runs this file with Electron; it works with plain Node too. To change the artwork, edit
 * brand/ and run `npm run all` there (which also copies these files) — see brand/README.md.
 *
 * Writes:
 *   build/OpenPassword.icon        Icon Composer document (mac.icon; electron-builder compiles it with actool)
 *   build/icon.icns             classic macOS icon (fallback for building without Xcode 26)
 *   build/icon.ico              Windows app icon, 16–256 px
 *   build/icons/NxN.png         Linux icon set, 16–1024 px
 *   build/icon.png              1024 px source
 *   assets/icon.png             512 px window icon (Linux)
 *   assets/trayTemplate.png     16 + @2x 32 px macOS menu bar template (black + alpha)
 *   assets/tray.png             32 + @2x 64 px Linux tray icon
 *   assets/tray-win.ico         Windows tray icon, 16–64 px
 *   src/renderer/logo.svg       the mark used by the app's own pages
 */
import { cpSync, existsSync, mkdirSync, rmSync } from "node:fs";
import path from "node:path";

const root = path.resolve(import.meta.dirname, "..");
const brand = path.resolve(root, "../../brand");
const E = (rel) => path.join(brand, "export", rel);

const files = [
  [E("desktop/macos/OpenPassword.icon"), "build/OpenPassword.icon"],
  [E("desktop/macos/OpenPassword.icns"), "build/icon.icns"],
  [E("desktop/windows/OpenPassword.ico"), "build/icon.ico"],
  [E("desktop/linux/icons"), "build/icons"],
  [E("desktop/icon-1024.png"), "build/icon.png"],
  [E("desktop/linux/icons/512x512.png"), "assets/icon.png"],
  [E("desktop/macos/trayTemplate.png"), "assets/trayTemplate.png"],
  [E("desktop/macos/trayTemplate@2x.png"), "assets/trayTemplate@2x.png"],
  [E("desktop/linux/tray.png"), "assets/tray.png"],
  [E("desktop/linux/tray@2x.png"), "assets/tray@2x.png"],
  [E("desktop/windows/tray.ico"), "assets/tray-win.ico"],
  [path.join(brand, "masters/mark.svg"), "src/renderer/logo.svg"],
];

let failed = false;
for (const [from, to] of files) {
  if (!existsSync(from)) {
    console.error(`missing ${path.relative(root, from)} — run \`npm run export\` in brand/ first`);
    failed = true;
    continue;
  }
  const dest = path.join(root, to);
  mkdirSync(path.dirname(dest), { recursive: true });
  rmSync(dest, { recursive: true, force: true });
  cpSync(from, dest, { recursive: true });
}
console.log(failed ? "some icons are missing" : "icons installed");
process.exit(failed ? 1 : 0); // under Electron there is no window to wait for
