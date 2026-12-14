/**
 * Builds standalone single-file executables of the CLI with `bun build --compile` (bun must be installed):
 *
 *   node scripts/build-binaries.mjs                      all targets
 *   node scripts/build-binaries.mjs darwin-arm64 linux-x64
 *
 * Output: dist/bin/opw-<os>-<arch>[.exe], plus SHA256SUMS. The binaries embed the bun runtime, so they run
 * without Node.js. The node bundle (dist/opw.mjs) is built first and compiled as is.
 */
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const TARGETS = ["darwin-arm64", "darwin-x64", "linux-x64", "linux-arm64", "windows-x64"];
const wanted = process.argv.slice(2);
for (const t of wanted) if (!TARGETS.includes(t)) throw new Error(`unknown target ${t} (targets: ${TARGETS.join(", ")})`);
const targets = wanted.length ? wanted : TARGETS;

const bunCheck = spawnSync("bun", ["--version"], { encoding: "utf8" });
if (bunCheck.status !== 0) {
  console.error("bun isn't installed: see https://bun.sh");
  process.exit(1);
}

const build = spawnSync(process.execPath, [path.join(root, "build.mjs")], { stdio: "inherit" });
if (build.status !== 0) process.exit(build.status ?? 1);

const outDir = path.join(root, "dist", "bin");
mkdirSync(outDir, { recursive: true });
const sums = [];
for (const t of targets) {
  const file = path.join(outDir, `opw-${t}${t.startsWith("windows") ? ".exe" : ""}`);
  rmSync(file, { force: true });
  const r = spawnSync("bun", ["build", "--compile", "--minify", `--target=bun-${t}`, path.join(root, "dist", "opw.mjs"), "--outfile", file], { stdio: ["ignore", "pipe", "inherit"], encoding: "utf8" });
  if (r.status !== 0) {
    console.error(`✗ ${t}`);
    process.exit(r.status ?? 1);
  }
  const hash = createHash("sha256").update(readFileSync(file)).digest("hex");
  sums.push(`${hash}  ${path.basename(file)}`);
  console.log(`✓ ${path.relative(root, file)}  ${(statSync(file).size / 1024 / 1024).toFixed(1)} MB`);
}
// keep the lines of targets that weren't rebuilt this time
const sumsFile = path.join(outDir, "SHA256SUMS");
const built = new Set(sums.map((l) => l.split("  ")[1]));
const kept = existsSync(sumsFile) ? readFileSync(sumsFile, "utf8").split("\n").filter((l) => l && !built.has(l.split("  ")[1]) && existsSync(path.join(outDir, l.split("  ")[1]))) : [];
writeFileSync(sumsFile, [...kept, ...sums].sort((a, b) => a.split("  ")[1].localeCompare(b.split("  ")[1])).join("\n") + "\n");
