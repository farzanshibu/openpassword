/**
 * Builds the desktop app into dist/:
 *   dist/main/main.js            main process (Node, CommonJS)
 *   dist/preload/*.js            sandboxed preload bridges
 *   dist/renderer/*              the app's own local pages (first run, Quick Access, offline)
 *
 *   node build.mjs            one-off build
 *   node build.mjs --watch    rebuild on change
 */
import * as esbuild from "esbuild";
import { copyFile, mkdir, readdir, rm } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = path.dirname(fileURLToPath(import.meta.url));
const dist = path.join(root, "dist");
const watch = process.argv.includes("--watch");

await rm(dist, { recursive: true, force: true });
await mkdir(path.join(dist, "renderer"), { recursive: true });

const common = {
  bundle: true,
  sourcemap: watch ? "inline" : false,
  minify: false,
  legalComments: "none",
  logLevel: "info",
  define: { "process.env.NODE_ENV": JSON.stringify(watch ? "development" : "production") },
};

const builds = [
  { ...common, entryPoints: { main: "src/main/main.ts" }, outdir: "dist/main", platform: "node", format: "cjs", target: "node22", external: ["electron"] },
  {
    ...common,
    entryPoints: { app: "src/preload/app.ts", "quick-access": "src/preload/quick-access.ts", setup: "src/preload/setup.ts", settings: "src/preload/settings.ts" },
    outdir: "dist/preload",
    platform: "node",
    format: "cjs",
    target: "chrome130",
    external: ["electron"],
  },
  {
    ...common,
    entryPoints: { setup: "src/renderer/setup.ts", "quick-access": "src/renderer/quick-access.ts", offline: "src/renderer/offline.ts", settings: "src/renderer/settings.ts" },
    outdir: "dist/renderer",
    platform: "browser",
    format: "iife",
    target: "chrome130",
  },
];

async function copyStatic() {
  for (const f of await readdir(path.join(root, "src/renderer"))) {
    if (/\.(html|css|svg)$/.test(f)) await copyFile(path.join(root, "src/renderer", f), path.join(dist, "renderer", f));
  }
}

if (watch) {
  for (const b of builds) await (await esbuild.context(b)).watch();
  await copyStatic();
  console.log("watching…");
} else {
  await Promise.all(builds.map((b) => esbuild.build({ ...b, absWorkingDir: root })));
  await copyStatic();
}
