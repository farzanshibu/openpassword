/**
 * Copies the extension's icons (static/icons/*.png) into a build's icons/ folder. The PNGs are exported
 * from the OpenPassword brand masters — regenerate them with `npm run all` in brand/ (see brand/README.md):
 *
 *   icon-16/32.png         the tile, small optical size (toolbar, favicon-sized places)
 *   icon-48/128.png        the tile, regular 2 (extensions page; 128 has the store's 16 px padding)
 *   toolbar-16/32.png      black + alpha template (Safari draws toolbar items from the alpha channel)
 *
 *   node scripts/icons.mjs <outDir>
 */
import { copyFile, mkdir, readdir } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";

const src = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../static/icons");

export async function makeIcons(outDir) {
  await mkdir(outDir, { recursive: true });
  const files = (await readdir(src)).filter((f) => f.endsWith(".png"));
  if (!files.length) throw new Error(`no icons in ${src}`);
  await Promise.all(files.map((f) => copyFile(path.join(src, f), path.join(outDir, f))));
}

if (process.argv[1] && import.meta.url === new URL(`file://${path.resolve(process.argv[1])}`).href) {
  await makeIcons(process.argv[2] ?? "dist/icons");
}
