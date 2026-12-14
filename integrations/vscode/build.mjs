/**
 * Bundles the extension into dist/extension.js. Uses the esbuild that's already installed for the repository
 * (run `npm ci` at the root first).
 */
import * as esbuild from "esbuild";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = path.dirname(fileURLToPath(import.meta.url));

await esbuild.build({
  absWorkingDir: root,
  entryPoints: ["src/extension.ts"],
  outfile: "dist/extension.js",
  bundle: true,
  platform: "node",
  format: "cjs",
  target: ["node18"],
  external: ["vscode"],
  legalComments: "none",
  logLevel: "warning",
});
