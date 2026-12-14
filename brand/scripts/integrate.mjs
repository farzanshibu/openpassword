/**
 * Copies the exported icon files into the apps (only files; the code that references them is edited by
 * hand). Where an app's folder carries the product name (a .icon document, the Safari Xcode project) the
 * existing one is found, so renaming it in the app needs no change here.
 *
 *   node scripts/integrate.mjs              copy everything
 *   node scripts/integrate.mjs --dry-run    list what would be copied
 *   node scripts/integrate.mjs web          only some apps (web, extension, desktop, mobile)
 */
import { cpSync, existsSync, mkdirSync, readdirSync, rmSync, statSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const brand = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const repo = path.resolve(brand, "..");
const dry = process.argv.includes("--dry-run");
const only = process.argv.slice(2).filter((a) => !a.startsWith("--"));
const want = (p) => only.length === 0 || only.includes(p);

const E = (rel) => path.join(brand, "export", rel);
const MS = (rel) => path.join(brand, "masters", rel);
const A = (rel) => path.join(repo, "apps", rel);

/** the Icon Composer document an app already has in `dir` (under apps/), else OpenPassword.icon */
const iconDoc = (dir) => `${dir}/${(existsSync(A(dir)) && readdirSync(A(dir)).find((n) => n.endsWith(".icon"))) || "OpenPassword.icon"}`;
/** the Safari container app's source folder: the one under extension/safari/<project>/ with an asset catalog */
function safariApp() {
  const base = "extension/safari";
  for (const project of readdirSync(A(base), { withFileTypes: true }).filter((d) => d.isDirectory())) {
    const found = readdirSync(A(`${base}/${project.name}`)).find((n) => existsSync(A(`${base}/${project.name}/${n}/Assets.xcassets`)));
    if (found) return `${base}/${project.name}/${found}`;
  }
  throw new Error("no Safari app with an asset catalog under apps/extension/safari");
}

const plan = [];
if (want("web")) {
  plan.push(
    [E("web/favicon.ico"), A("web/src/app/favicon.ico")],
    [E("web/icon.svg"), A("web/src/app/icon.svg")],
    [E("web/apple-touch-icon.png"), A("web/src/app/apple-icon.png")],
    ...[192, 512].flatMap((s) => [
      [E(`web/icon-${s}.png`), A(`web/public/icons/icon-${s}.png`)],
      [E(`web/icon-maskable-${s}.png`), A(`web/public/icons/icon-maskable-${s}.png`)],
    ]),
  );
}
if (want("extension")) {
  for (const f of ["icon-16.png", "icon-32.png", "icon-48.png", "icon-128.png", "toolbar-16.png", "toolbar-32.png"]) {
    plan.push([E(`extension/${f}`), A(`extension/static/icons/${f}`)]);
  }
  const app = safariApp();
  plan.push(
    [E("safari/AppIcon.appiconset"), A(`${app}/Assets.xcassets/AppIcon.appiconset`), "dir"],
    [E("safari/AppIcon.icon"), A(`${app}/AppIcon.icon`), "dir"],
    [E("safari/Icon.png"), A(`${app}/Resources/Icon.png`)],
  );
}
if (want("desktop")) {
  plan.push(
    [E("desktop/macos/OpenPassword.icon"), A(iconDoc("desktop/build")), "dir"],
    [E("desktop/macos/OpenPassword.icns"), A("desktop/build/icon.icns")],
    [E("desktop/windows/OpenPassword.ico"), A("desktop/build/icon.ico")],
    [E("desktop/linux/icons"), A("desktop/build/icons"), "dir"],
    [E("desktop/icon-1024.png"), A("desktop/build/icon.png")],
    [E("desktop/linux/icons/512x512.png"), A("desktop/assets/icon.png")],
    [E("desktop/macos/trayTemplate.png"), A("desktop/assets/trayTemplate.png")],
    [E("desktop/macos/trayTemplate@2x.png"), A("desktop/assets/trayTemplate@2x.png")],
    [E("desktop/linux/tray.png"), A("desktop/assets/tray.png")],
    [E("desktop/linux/tray@2x.png"), A("desktop/assets/tray@2x.png")],
    [E("desktop/windows/tray.ico"), A("desktop/assets/tray-win.ico")],
    [MS("mark.svg"), A("desktop/src/renderer/logo.svg")],
  );
}

if (want("mobile")) {
  plan.push(
    [E("mobile/ios/OpenPassword.icon"), A(iconDoc("mobile/assets")), "dir"],
    ...["android-icon-background", "android-icon-foreground", "android-icon-monochrome", "favicon", "icon", "splash-icon"].map((f) => [
      E(`mobile/android/expo/${f}.png`),
      A(`mobile/assets/images/${f}.png`),
    ]),
  );
}

for (const [from, to, kind] of plan) {
  if (!existsSync(from)) throw new Error(`missing export ${path.relative(repo, from)} — run npm run export first`);
  console.log(`${dry ? "would copy" : "copy"} ${path.relative(repo, from)} → ${path.relative(repo, to)}`);
  if (dry) continue;
  mkdirSync(path.dirname(to), { recursive: true });
  if (kind === "dir" || statSync(from).isDirectory()) {
    rmSync(to, { recursive: true, force: true });
    cpSync(from, to, { recursive: true });
  } else cpSync(from, to);
}
console.log(`${dry ? "planned" : "copied"} ${plan.length} items`);
