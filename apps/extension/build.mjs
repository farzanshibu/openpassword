/**
 * Builds the extension for each browser from the same source:
 *   node build.mjs                      Chrome / Edge / Brave → dist/
 *   node build.mjs --target firefox     Firefox → dist-firefox/
 *   node build.mjs --target safari      Safari → dist-safari/ (the Xcode project in safari/ uses it)
 *   node build.mjs --target all         all three
 *   node build.mjs --watch [--target …] rebuild on change
 *   node build.mjs --out <dir>          one target somewhere else (tests that need a build of their own)
 *
 * What differs per browser is only the manifest and the background format:
 *  - Chrome: MV3 service worker (ES module) + an offscreen document for clearing the clipboard.
 *  - Firefox: background scripts (an event page with a DOM, so no offscreen document), gecko settings.
 *    HTTP sign-in requests are answered through webRequestBlocking (Chrome: webRequestAuthProvider).
 *  - Safari: a non-persistent background page; inpage.js is also web-accessible so it can put itself
 *    in the page when Safari runs it in the isolated world (see src/inpage/webauthn.ts).
 */
import * as esbuild from "esbuild";
import { copyFile, cp, mkdir, readFile, rm, writeFile } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { makeIcons } from "./scripts/icons.mjs";

const root = path.dirname(fileURLToPath(import.meta.url));
const watch = process.argv.includes("--watch");
const ti = process.argv.indexOf("--target");
const want = ti > 0 ? process.argv[ti + 1] : "chrome";
const TARGETS = want === "all" ? ["chrome", "firefox", "safari"] : [want];
for (const t of TARGETS) if (!["chrome", "firefox", "safari"].includes(t)) throw new Error(`unknown target ${t} (chrome, firefox, safari, all)`);
const oi = process.argv.indexOf("--out");
const out = oi > 0 ? path.resolve(process.argv[oi + 1]) : null;
if (out && TARGETS.length > 1) throw new Error("--out is for one target");
const pkg = JSON.parse(await readFile(path.join(root, "package.json"), "utf8"));

export const OUT = { chrome: "dist", firefox: "dist-firefox", safari: "dist-safari" };
/** Firefox add-on id (needed for storage and for signing; keep it stable) */
export const GECKO_ID = "openpassword@extension.self-hosted";

/** the languages besides English (static/_locales has the manifest texts, src/locales the interface) */
const LOCALES = ["es", "fr", "de", "pt-BR", "ja", "zh-CN"];

/** locales/<code>.json: @openpassword/core's catalog plus the extension's own, loaded at run time (src/shared/i18n.ts) */
async function writeCatalogs(dist) {
  await mkdir(path.join(dist, "locales"), { recursive: true });
  for (const code of LOCALES) {
    const sources = [path.join(root, "../../packages/core/src/i18n/locales", `${code}.json`), path.join(root, "src/locales", `${code}.json`)];
    const [core, own] = await Promise.all(sources.map(async (f) => JSON.parse(await readFile(f, "utf8"))));
    await writeFile(path.join(dist, "locales", `${code}.json`), JSON.stringify({ ...core, ...own }));
  }
}

/** The Chrome manifest in static/ is the base; Firefox and Safari get theirs from it. */
export function manifestFor(target, base) {
  const m = structuredClone(base);
  m.version = pkg.version;
  if (target === "chrome") return m;
  delete m.minimum_chrome_version;
  const drop = new Set(["offscreen", "favicon", "webRequestAuthProvider"]);
  // Safari has no idle API (auto-lock falls back to inactivity), no clipboard reading, no answering of HTTP sign-in
  // requests, and native messaging only with its own app
  if (target === "safari") ["idle", "clipboardRead", "webRequest"].forEach((p) => drop.add(p));
  m.permissions = m.permissions.filter((p) => !drop.has(p));
  if (target === "firefox") {
    m.permissions.push("webRequestBlocking");
    m.background = { scripts: ["background.js"] };
    m.browser_specific_settings = {
      gecko: {
        id: GECKO_ID,
        // 128: content_scripts "world": "MAIN" (passkeys); 140 (ESR): data_collection_permissions
        strict_min_version: "140.0",
        data_collection_permissions: { required: ["none"] },
      },
      gecko_android: { strict_min_version: "142.0" },
    };
  } else {
    delete m.optional_permissions;
    // Safari MV3: a background page without "persistent" (always non-persistent there)
    m.background = { scripts: ["background.js"] };
    m.web_accessible_resources = [...(m.web_accessible_resources ?? []), { resources: ["inpage.js"], matches: ["http://*/*", "https://*/*"] }];
    // Safari draws toolbar items as template images (alpha only): use the knocked-out tile, not the colour one
    m.action = { ...m.action, default_icon: { 16: "icons/toolbar-16.png", 32: "icons/toolbar-32.png" } };
  }
  return m;
}

const common = {
  bundle: true,
  platform: "browser",
  sourcemap: watch ? "inline" : false,
  minify: false,
  legalComments: "none",
  logLevel: "info",
  define: { "process.env.NODE_ENV": JSON.stringify(watch ? "development" : "production") },
  jsx: "automatic",
};

/**
 * React DOM sets `innerHTML` only for `dangerouslySetInnerHTML`, which OpenPassword never uses: that sink is
 * replaced by an error, so no page or item text can ever be parsed as HTML in the popup (and the Firefox
 * linter has nothing to flag). Fails the build if React changes so the patch no longer applies.
 */
const noReactInnerHtml = {
  name: "no-react-innerhtml",
  setup(b) {
    b.onLoad({ filter: /react-dom[\\/]cjs[\\/]react-dom-client\.(production|development)\.js$/ }, async (args) => {
      const src = await readFile(args.path, "utf8");
      const re = /\(domElement\.innerHTML = key\)/g;
      const n = (src.match(re) ?? []).length;
      if (n !== 2) throw new Error(`no-react-innerhtml: expected 2 dangerouslySetInnerHTML sinks in ${args.path}, found ${n}`);
      return { contents: src.replace(re, '(() => { throw Error("dangerouslySetInnerHTML is disabled in OpenPassword"); })()'), loader: "js" };
    });
  },
};

/**
 * @openpassword/core's modules only declare things (no side effects at load), but esbuild can't know that for big
 * module-level constants (the word list, category templates): say so, so the content script only gets what it uses.
 */
const coreIsPure = {
  name: "core-is-pure",
  setup(b) {
    const core = path.resolve(root, "../../packages/core/src") + path.sep;
    b.onResolve({ filter: /.*/ }, async (args) => {
      if (args.pluginData === "core-is-pure" || !(args.path.startsWith("@openpassword/core") || args.importer.startsWith(core))) return undefined;
      const r = await b.resolve(args.path, { kind: args.kind, importer: args.importer, resolveDir: args.resolveDir, pluginData: "core-is-pure" });
      if (r.errors.length || !r.path.startsWith(core)) return undefined;
      return { path: r.path, sideEffects: false };
    });
  },
};

const ENGINE = { chrome: ["chrome120"], firefox: ["firefox140"], safari: ["safari16.4"] };

function entriesFor(target, outdir) {
  const list = [
    // Chrome: an MV3 service worker (module); Firefox / Safari: a background page script
    { entryPoints: { background: "src/background/index.ts" }, format: target === "chrome" ? "esm" : "iife" },
    { entryPoints: { content: "src/content/index.ts" }, format: "iife" },
    { entryPoints: { inpage: "src/inpage/webauthn.ts" }, format: "iife" },
    { entryPoints: { popup: "src/popup/main.tsx" }, format: "iife", minify: !watch }, // React is large; the rest stays readable
    // OpenPassword's UI inside pages (inline menu, prompts, passkey dialogs) and the fill confirmation window
    { entryPoints: { frame: "src/frame/frame.ts" }, format: "iife" },
  ];
  if (target === "chrome") list.push({ entryPoints: { offscreen: "src/offscreen/offscreen.ts" }, format: "iife" });
  return list.map((e) => ({
    ...common,
    define: { ...common.define, __TARGET__: JSON.stringify(target) },
    // folds `__TARGET__ === "chrome"` so other browsers' code paths are left out (e.g. offscreen in Firefox)
    minifySyntax: true,
    plugins: [noReactInnerHtml, coreIsPure],
    target: ENGINE[target],
    ...e,
    absWorkingDir: root,
    outdir,
  }));
}

async function buildTarget(target) {
  const dist = out ?? path.join(root, OUT[target]);
  await rm(dist, { recursive: true, force: true });
  await mkdir(dist, { recursive: true });
  const base = JSON.parse(await readFile(path.join(root, "static/manifest.json"), "utf8"));
  await writeFile(path.join(dist, "manifest.json"), JSON.stringify(manifestFor(target, base), null, 2));
  await copyFile(path.join(root, "static/popup.html"), path.join(dist, "popup.html"));
  await copyFile(path.join(root, "static/frame.html"), path.join(dist, "frame.html"));
  if (target === "chrome") await copyFile(path.join(root, "static/offscreen.html"), path.join(dist, "offscreen.html"));
  await makeIcons(path.join(dist, "icons"));
  await cp(path.join(root, "static/_locales"), path.join(dist, "_locales"), { recursive: true });
  await writeCatalogs(dist);
  const entries = entriesFor(target, dist);
  if (watch) {
    for (const e of entries) await (await esbuild.context(e)).watch();
  } else {
    await Promise.all(entries.map((e) => esbuild.build(e)));
    console.log(`built ${pkg.name}@${pkg.version} for ${target} → ${path.relative(process.cwd(), dist) || OUT[target]}`);
  }
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  for (const t of TARGETS) await buildTarget(t);
  if (watch) console.log("watching for changes… (manifests and icons are written once)");
}
