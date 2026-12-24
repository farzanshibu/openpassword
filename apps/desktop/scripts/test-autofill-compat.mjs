/**
 * Checks the AutoFill extension's Swift crypto against @openpassword/core: JavaScript writes an autofill file, a test build
 * of the extension's code opens it with the password, computes a one-time code, signs a passkey assertion and
 * creates (queues) a passkey; JavaScript verifies all of it. Then the matching of the text snippet helper, as pure logic:
 * no key press is watched. macOS + Xcode only.
 *
 *   npm run test:native -w @openpassword/desktop
 */
import { execFileSync } from "node:child_process";
import { mkdtempSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";

if (process.platform !== "darwin") {
  console.log("skipped (macOS only)");
  process.exit(0);
}
const native = path.resolve(import.meta.dirname, "../native/macos");
const work = mkdtempSync(path.join(process.env.OPENPASSWORD_TEST_TMP || os.tmpdir(), "opw-autofill-compat-"));
const node = [process.execPath, "--experimental-strip-types", "--no-warnings", path.join(native, "tests/compat.mts")];
execFileSync(node[0], [...node.slice(1), "make", work], { stdio: "inherit" });
const bin = path.join(work, "compat-test");
const src = ["Crypto.swift", "Passkeys.swift", "TOTP.swift", "Store.swift"].map((f) => path.join(native, "AutoFill", f));
execFileSync("xcrun", ["swiftc", "-O", "-target", `${process.arch === "arm64" ? "arm64" : "x86_64"}-apple-macos14.0`, "-o", bin, ...src, path.join(native, "tests/main.swift")], { stdio: "inherit" });
writeFileSync(path.join(work, "swift-out.json"), execFileSync(bin, [work, path.join(native, "AutoFill/public_suffix_list.txt")]));
execFileSync(node[0], [...node.slice(1), "verify", work], { stdio: "inherit" });

const snippets = path.join(work, "snippets-test");
execFileSync("xcrun", ["swiftc", "-O", "-parse-as-library", "-o", snippets, path.join(native, "Snippets/Matcher.swift"), path.join(native, "tests/snippets.swift")], { stdio: "inherit" });
execFileSync(snippets, [], { stdio: "inherit" });
