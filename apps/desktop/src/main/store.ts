import { app } from "electron";
import { mkdirSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import path from "node:path";

/** Small JSON files in the app's data folder, written atomically (temp file + rename) and readable only by the user. */
export function readJson(name: string): unknown {
  try {
    return JSON.parse(readFileSync(path.join(app.getPath("userData"), name), "utf8"));
  } catch {
    return null;
  }
}

export function writeJson(name: string, value: unknown) {
  const dir = app.getPath("userData");
  mkdirSync(dir, { recursive: true });
  const file = path.join(dir, name);
  const tmp = `${file}.${process.pid}.tmp`;
  writeFileSync(tmp, JSON.stringify(value, null, 2), { mode: 0o600 });
  renameSync(tmp, file);
}
