/**
 * Builds the SDK: dist/index.js, one ES module for Node 20+ with @openpassword/core bundled in (node: built-ins stay
 * imports). Types come from the TypeScript sources (package.json "types").
 *   node build.mjs
 */
import * as esbuild from "esbuild";
import { readFile } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = path.dirname(fileURLToPath(import.meta.url));
const pkg = JSON.parse(await readFile(path.join(root, "package.json"), "utf8"));
await esbuild.build({
  absWorkingDir: root,
  entryPoints: ["src/index.ts"],
  outfile: "dist/index.js",
  bundle: true,
  platform: "node",
  format: "esm",
  target: ["node20"],
  legalComments: "none",
  logLevel: "warning",
});
console.log(`built ${pkg.name}@${pkg.version} → dist/index.js`);
