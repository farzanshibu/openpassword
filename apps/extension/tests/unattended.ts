import fs from "node:fs";
import os from "node:os";
import path from "node:path";

/**
 * A copy of a build that doesn't notice whether someone is at this computer. The extension locks as soon as the screen
 * is locked, and would do so in the middle of a test that runs meanwhile. Without the permission it goes by its own use.
 */
export function unattended(dist: string): string {
  const copy = fs.mkdtempSync(path.join(os.tmpdir(), "opw-ext-build-"));
  fs.cpSync(dist, copy, { recursive: true });
  const file = path.join(copy, "manifest.json");
  const manifest = JSON.parse(fs.readFileSync(file, "utf8")) as { permissions: string[] };
  fs.writeFileSync(file, JSON.stringify({ ...manifest, permissions: manifest.permissions.filter((p) => p !== "idle") }));
  process.on("exit", () => fs.rmSync(copy, { recursive: true, force: true }));
  return copy;
}
