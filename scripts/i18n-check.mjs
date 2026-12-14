// Fails when a translated app has text that some language is missing or whose placeholders differ.
//   node scripts/i18n-check.mjs <source dir>[,<dir>…] <locale dir>
// The locale dir holds one <code>.json per language: { "English text": "translation" | { one, other } }.
import fs from "node:fs";
import path from "node:path";

const [sources, localeDir] = process.argv.slice(2);
if (!sources || !localeDir) {
  console.error("usage: node scripts/i18n-check.mjs <source dir>[,<dir>…] <locale dir>");
  process.exit(2);
}
const LOCALES = ["es", "fr", "de", "pt-BR", "ja", "zh-CN"];
const SKIP = new Set(["node_modules", "dist", ".next", "build", "locales"]);

function* files(dir) {
  for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
    if (SKIP.has(e.name) || e.name.startsWith(".")) continue;
    const p = path.join(dir, e.name);
    if (e.isDirectory()) yield* files(p);
    else if (/\.(tsx?|mjs)$/.test(e.name) && !/\.(test|e2e)\./.test(e.name)) yield p;
  }
}

const STRING = String.raw`("(?:[^"\\\n]|\\.)*"|'(?:[^'\\\n]|\\.)*'|\`(?:[^\`\\$]|\\.)*\`)`;
const unquote = (s) => s.slice(1, -1).replace(/\\n/g, "\n").replace(/\\(["'`\\])/g, "$1");
const keys = new Set();
for (const dir of sources.split(",")) {
  for (const file of files(dir)) {
    const src = fs.readFileSync(file, "utf8");
    for (const m of src.matchAll(new RegExp(String.raw`(?<![\w.$])t\(\s*${STRING}`, "g"))) keys.add(unquote(m[1]));
    for (const m of src.matchAll(new RegExp(String.raw`(?<![\w.$])tn\(\s*${STRING}\s*,\s*${STRING}`, "g"))) keys.add(unquote(m[2]));
    // text kept in tables and translated where it's shown: msg("…")
    for (const m of src.matchAll(new RegExp(String.raw`(?<![\w.$])msg\(\s*${STRING}`, "g"))) keys.add(unquote(m[1]));
  }
}

const placeholders = (s) => [...new Set(s.match(/\{\w+\}/g) ?? [])].sort().join();
let failed = false;
for (const locale of LOCALES) {
  const file = path.join(localeDir, `${locale}.json`);
  const catalog = fs.existsSync(file) ? JSON.parse(fs.readFileSync(file, "utf8")) : {};
  const missing = [...keys].filter((k) => !catalog[k]);
  const wrong = [...keys].filter((k) => {
    const v = catalog[k];
    if (!v) return false;
    if (typeof v === "string") return placeholders(v) !== placeholders(k);
    // a plural form may leave the number out ("one item"), but must not invent placeholders
    return !v.other || Object.values(v).some((f) => (f.match(/\{\w+\}/g) ?? []).some((p) => !k.includes(p)));
  });
  if (missing.length || wrong.length) {
    failed = true;
    console.log(`${locale}: ${missing.length} missing, ${wrong.length} with wrong placeholders`);
    for (const k of [...missing, ...wrong].slice(0, 10)) console.log("   ", JSON.stringify(k));
  }
}
console.log(`${keys.size} texts checked against ${LOCALES.length} languages: ${failed ? "FAILED" : "ok"}`);
process.exit(failed ? 1 : 0);
