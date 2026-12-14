/**
 * Where the CLI keeps its state (shared with the SDK, which can reuse an `opw signin` session), and safe writes:
 * the directory is created 0700 and files 0600 (POSIX); writes are atomic (temp file + rename).
 */
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { randomBytes } from "node:crypto";

export function configDir(): string {
  const env = process.env.OPENPASSWORD_CONFIG_DIR;
  if (env) return path.resolve(env);
  if (process.platform === "win32") return path.join(process.env.APPDATA || path.join(os.homedir(), "AppData", "Roaming"), "OpenPassword", "cli");
  const xdg = process.env.XDG_CONFIG_HOME;
  return path.join(xdg && path.isAbsolute(xdg) ? xdg : path.join(os.homedir(), ".config"), "opw");
}

export const configPath = (...parts: string[]) => path.join(configDir(), ...parts);

export function ensureDir(dir: string) {
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  if (process.platform !== "win32") {
    try {
      const st = fs.statSync(dir);
      if (st.mode & 0o077) fs.chmodSync(dir, 0o700);
    } catch {
      /* not ours to fix */
    }
  }
}

/** Atomic write; the file is created with `mode` (default 0600) before any data is written to it. */
export function writeFileAtomic(file: string, data: string | Uint8Array, mode = 0o600) {
  ensureDir(path.dirname(file));
  const tmp = `${file}.${process.pid}.${randomBytes(4).toString("hex")}.tmp`;
  const fd = fs.openSync(tmp, "wx", mode);
  try {
    if (typeof data === "string") fs.writeSync(fd, data);
    else fs.writeSync(fd, data);
    fs.fsyncSync(fd);
  } finally {
    fs.closeSync(fd);
  }
  try {
    fs.renameSync(tmp, file);
  } catch (e) {
    fs.rmSync(tmp, { force: true });
    throw e;
  }
  if (process.platform !== "win32") fs.chmodSync(file, mode);
}

export function readJson<T>(file: string): T | null {
  try {
    return JSON.parse(fs.readFileSync(file, "utf8")) as T;
  } catch (e) {
    if ((e as NodeJS.ErrnoException).code === "ENOENT") return null;
    if (e instanceof SyntaxError) return null; // damaged: treated as missing
    throw e;
  }
}

export function writeJson(file: string, value: unknown) {
  writeFileAtomic(file, JSON.stringify(value, null, 2) + "\n");
}

export function removeFile(file: string) {
  fs.rmSync(file, { force: true });
}
