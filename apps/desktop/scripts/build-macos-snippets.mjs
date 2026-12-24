/**
 * Builds the helper that types text snippets (native/macos/Snippets), for both kinds of Mac:
 *   native/macos/build/snippets/openpassword-snippets
 * build/after-pack.cjs puts it into the app, where electron-builder signs it with the rest. Needs Xcode or its Command
 * Line Tools.
 *
 *   node scripts/build-macos-snippets.mjs
 */
import { execFileSync } from "node:child_process";
import { mkdirSync } from "node:fs";
import path from "node:path";

if (process.platform !== "darwin") {
  console.log("build-macos-snippets: skipped (macOS only)");
  process.exit(0);
}
const dir = path.resolve(import.meta.dirname, "../native/macos");
const out = path.join(dir, "build/snippets");
mkdirSync(out, { recursive: true });
const run = (...args) => execFileSync("xcrun", args, { stdio: "inherit" });
const parts = ["arm64", "x86_64"].map((arch) => {
  const file = path.join(out, arch);
  run("swiftc", "-O", "-swift-version", "5", "-target", `${arch}-apple-macos12.0`, "-o", file, path.join(dir, "Snippets/Matcher.swift"), path.join(dir, "Snippets/main.swift"));
  return file;
});
const helper = path.join(out, "openpassword-snippets");
run("lipo", "-create", "-output", helper, ...parts);
execFileSync("codesign", ["--force", "--options", "runtime", "--timestamp=none", "--identifier", "org.openpassword.desktop.snippets", "--sign", "-", helper], { stdio: "inherit" });
console.log(`built ${helper}`);
