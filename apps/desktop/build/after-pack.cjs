/**
 * electron-builder afterPack: puts the helper for text snippets (native/macos/Snippets, built by the package scripts) into
 * OpenPassword.app/Contents/Helpers, where electron-builder signs it like the app, and the macOS AutoFill extension (native/macos, built with
 * `npm run build:autofill`) into OpenPassword.app/Contents/PlugIns. It keeps its own signature and entitlements
 * (mac.signIgnore), so build it signed the way you want first — ad-hoc by default, or with your team.
 */
const fs = require("node:fs");
const path = require("node:path");

const APPEX = "OpenPassword AutoFill.appex";
const HELPER = "openpassword-snippets";

exports.default = async function afterPack(context) {
  if (context.electronPlatformName !== "darwin") return;
  const contents = path.join(context.appOutDir, `${context.packager.appInfo.productFilename}.app`, "Contents");
  const helper = path.join(context.packager.projectDir, "native/macos/build/snippets", HELPER);
  if (fs.existsSync(helper)) {
    fs.mkdirSync(path.join(contents, "Helpers"), { recursive: true });
    fs.copyFileSync(helper, path.join(contents, "Helpers", HELPER));
    console.log(`  • embedded ${HELPER}`);
  } else console.log("  • text snippets helper not built (npm run build:snippets -w @openpassword/desktop) — packaging without it");
  const appex = path.join(context.packager.projectDir, "native/macos/build/Build/Products/Release", APPEX);
  if (!fs.existsSync(appex)) {
    console.log(`  • AutoFill extension not built (npm run build:autofill -w @openpassword/desktop) — packaging without it`);
    return;
  }
  const dest = path.join(contents, "PlugIns", APPEX);
  fs.rmSync(dest, { recursive: true, force: true });
  fs.mkdirSync(path.dirname(dest), { recursive: true });
  fs.cpSync(appex, dest, { recursive: true, verbatimSymlinks: true });
  console.log(`  • embedded ${APPEX}`);
};
