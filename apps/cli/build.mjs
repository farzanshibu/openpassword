/**
 * Bundles the CLI into one runnable file: dist/opw.mjs (Node 20+).
 *   node build.mjs
 */
import * as esbuild from "esbuild";
import { chmod, mkdir, readFile } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = path.dirname(fileURLToPath(import.meta.url));
const pkg = JSON.parse(await readFile(path.join(root, "package.json"), "utf8"));
const out = path.join(root, "dist", "opw.mjs");
await mkdir(path.dirname(out), { recursive: true });

await esbuild.build({
  absWorkingDir: root,
  entryPoints: ["src/main.ts"],
  outfile: out,
  bundle: true,
  platform: "node",
  format: "esm",
  target: ["node20"],
  minify: false,
  legalComments: "none",
  logLevel: "warning",
  banner: { js: "#!/usr/bin/env node" },
  define: { __OPENPASSWORD_VERSION__: JSON.stringify(pkg.version) },
});
await chmod(out, 0o755);
console.log(`built ${pkg.name}@${pkg.version} → ${path.relative(process.cwd(), out) || out}`);
