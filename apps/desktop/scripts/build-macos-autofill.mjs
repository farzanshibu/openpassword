/**
 * Builds the macOS AutoFill credential provider extension (native/macos) with xcodebuild:
 *   native/macos/build/Build/Products/Release/OpenPassword AutoFill.appex   (universal: arm64 + x86_64)
 *
 * Signing:
 *  - default: ad-hoc. xcodebuild compiles without signing (the AutoFill entitlement is restricted, so Xcode wants a
 *    provisioning profile), then codesign signs ad-hoc with the extension's entitlements. macOS registers such an
 *    extension but won't run it: running needs a Developer Program team (see native/macos/README.md).
 *  - with a team: OPENPASSWORD_DEVELOPMENT_TEAM=ABCDE12345 OPENPASSWORD_PROVISIONING_PROFILE="<profile name>"
 *    [OPENPASSWORD_CODE_SIGN_IDENTITY="Developer ID Application"] [OPENPASSWORD_APP_GROUP=ABCDE12345.org.openpassword.autofill]
 *    and Xcode signs it.
 *
 *   node scripts/build-macos-autofill.mjs
 */
import { execFileSync } from "node:child_process";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import path from "node:path";

if (process.platform !== "darwin") {
  console.log("build-macos-autofill: skipped (macOS only)");
  process.exit(0);
}
const dir = path.resolve(import.meta.dirname, "../native/macos");
const build = path.join(dir, "build");
const team = process.env.OPENPASSWORD_DEVELOPMENT_TEAM ?? "";
const group = process.env.OPENPASSWORD_APP_GROUP ?? (team ? `${team}.org.openpassword.autofill` : "group.org.openpassword.autofill");
const identity = process.env.OPENPASSWORD_CODE_SIGN_IDENTITY ?? (team ? "Developer ID Application" : "-");
const settings = [`SYMROOT=${build}/Build/Products`, `OBJROOT=${build}/Intermediates`, `OPENPASSWORD_APP_GROUP=${group}`];
if (team) settings.push(`OPENPASSWORD_DEVELOPMENT_TEAM=${team}`, `OPENPASSWORD_CODE_SIGN_IDENTITY=${identity}`, `OPENPASSWORD_PROVISIONING_PROFILE=${process.env.OPENPASSWORD_PROVISIONING_PROFILE ?? ""}`);
else settings.push("CODE_SIGNING_ALLOWED=NO");

execFileSync("xcodebuild", ["-project", path.join(dir, "OpenPasswordAutoFill.xcodeproj"), "-target", "AutoFill", "-configuration", "Release", ...settings], { stdio: "inherit" });

const appex = path.join(build, "Build/Products/Release/OpenPassword AutoFill.appex");
if (!team) {
  const ent = readFileSync(path.join(dir, "AutoFill/AutoFill.entitlements"), "utf8").replaceAll("$(OPENPASSWORD_APP_GROUP)", group);
  mkdirSync(build, { recursive: true });
  const entPath = path.join(build, "AutoFill.entitlements");
  writeFileSync(entPath, ent);
  execFileSync("codesign", ["--force", "--options", "runtime", "--timestamp=none", "--sign", "-", "--entitlements", entPath, appex], { stdio: "inherit" });
}
execFileSync("codesign", ["--verify", "--strict", "--verbose=1", appex], { stdio: "inherit" });
console.log(`built ${appex} (app group ${group}, ${team ? `team ${team}` : "ad-hoc"})`);
