/**
 * Builds the Safari app (the container app with the OpenPassword web extension inside) from dist-safari/.
 *
 *   node scripts/safari.mjs                  build (Debug, "Sign to Run Locally") → prints the .app path
 *   node scripts/safari.mjs --open           … and launch it (registers the extension with Safari)
 *   node scripts/safari.mjs --release        Release configuration
 *
 * Environment:
 *   DEVELOPMENT_TEAM=ABCDE12345  sign with your Apple team instead of ad-hoc (then Safari doesn't need
 *                                "Allow Unsigned Extensions")
 *   SAFARI_DERIVED_DATA=<dir>    where Xcode puts the build (default: safari/build, git-ignored)
 *
 * The Xcode project (safari/OpenPassword) was generated with
 *   xcrun safari-web-extension-converter dist-safari --project-location safari --app-name OpenPassword \
 *     --bundle-identifier local.openpassword.safari --swift --macos-only --no-open --no-prompt
 * and adapted by hand (bundle id of the app, macOS 13 deployment target, no-op native handler). It
 * references ../../../dist-safari, so `npm run build:safari` (done here first) is all it needs.
 */
import { execFileSync } from "node:child_process";
import { existsSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const args = process.argv.slice(2);
const config = args.includes("--release") ? "Release" : "Debug";
const derived = process.env.SAFARI_DERIVED_DATA ?? path.join(root, "safari/build");
const team = process.env.DEVELOPMENT_TEAM ?? "";

execFileSync("node", ["build.mjs", "--target", "safari"], { cwd: root, stdio: "inherit" });

const signing = team ? [`DEVELOPMENT_TEAM=${team}`, "CODE_SIGN_STYLE=Automatic"] : ["CODE_SIGN_IDENTITY=-", "CODE_SIGN_STYLE=Manual", "DEVELOPMENT_TEAM="];
execFileSync(
  "xcodebuild",
  ["-project", "safari/OpenPassword/OpenPassword.xcodeproj", "-scheme", "OpenPassword", "-configuration", config, "-derivedDataPath", derived, ...signing, "build"],
  { cwd: root, stdio: ["ignore", "inherit", "inherit"] },
);

const app = path.join(derived, "Build/Products", config, "OpenPassword.app");
if (!existsSync(app)) throw new Error(`build finished but ${app} is missing`);
console.log(`\nSafari app: ${app}`);
if (args.includes("--open")) {
  execFileSync("open", [app]);
  console.log("Launched. In Safari: Settings → Extensions → turn on OpenPassword (unsigned builds need Develop → Developer Settings → Allow Unsigned Extensions first).");
}
