/**
 * electron-builder afterPack: puts the macOS AutoFill extension (native/macos, built with
 * `npm run build:autofill`) into OpenPassword.app/Contents/PlugIns. It keeps its own signature and entitlements
 * (mac.signIgnore), so build it signed the way you want first — ad-hoc by default, or with your team.
 */
const fs = require("node:fs");
const path = require("node:path");

const APPEX = "OpenPassword AutoFill.appex";

exports.default = async function afterPack(context) {
  if (context.electronPlatformName !== "darwin") return;
  const appex = path.join(context.packager.projectDir, "native/macos/build/Build/Products/Release", APPEX);
  if (!fs.existsSync(appex)) {
    console.log(`  • AutoFill extension not built (npm run build:autofill -w @openpassword/desktop) — packaging without it`);
    return;
  }
  const app = path.join(context.appOutDir, `${context.packager.appInfo.productFilename}.app`);
  const dest = path.join(app, "Contents", "PlugIns", APPEX);
  fs.rmSync(dest, { recursive: true, force: true });
  fs.mkdirSync(path.dirname(dest), { recursive: true });
  fs.cpSync(appex, dest, { recursive: true, verbatimSymlinks: true });
  console.log(`  • embedded ${APPEX}`);
};
