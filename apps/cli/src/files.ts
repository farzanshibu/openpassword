/**
 * Where the CLI keeps its state, and safe file writes.
 *
 *   <config dir>/config.json            known accounts: server, email, user id, encrypted keyset, KDF salt,
 *                                       Secret Key (only when no OS keychain is available)
 *   <config dir>/sessions/<user>.json   the encrypted session (see session.ts)
 *   <config dir>/offline/<user>.json    the encrypted offline copy (ciphertext exactly as the server stores it)
 *   <config dir>/sa-cache/<hash>.json   encrypted service account session cache
 *
 * The directory is created 0700 and every file 0600 (POSIX). Writes are atomic (temp file + rename), so a
 * crash or a concurrent command never leaves a half-written file behind.
 */
import fs from "node:fs";
import path from "node:path";
import { randomBytes } from "node:crypto";

export { configDir, configPath, ensureDir, readJson, removeFile, writeFileAtomic, writeJson } from "@openpassword/sdk/fs-util";

/** Writes a file the user asked for (decrypted output): refuses to overwrite without `force`, mode 0600 by default. */
export function writeOutputFile(file: string, data: string | Uint8Array, opts: { force?: boolean; mode?: number } = {}) {
  const mode = opts.mode ?? 0o600;
  if (fs.existsSync(file) && !opts.force) return false;
  const dir = path.dirname(path.resolve(file));
  fs.mkdirSync(dir, { recursive: true });
  const tmp = path.join(dir, `.${path.basename(file)}.${process.pid}.${randomBytes(4).toString("hex")}.tmp`);
  const fd = fs.openSync(tmp, "wx", mode);
  try {
    if (typeof data === "string") fs.writeSync(fd, data);
    else fs.writeSync(fd, data);
  } finally {
    fs.closeSync(fd);
  }
  fs.renameSync(tmp, file);
  if (process.platform !== "win32") fs.chmodSync(file, mode);
  return true;
}

export function parseFileMode(s: string | undefined, fallback = 0o600): number {
  if (s === undefined) return fallback;
  if (!/^0?[0-7]{3}$/.test(s)) throw new Error(`invalid file mode "${s}" (use octal, like 0600)`);
  return parseInt(s, 8);
}

export async function readStdin(): Promise<Buffer> {
  const chunks: Buffer[] = [];
  for await (const c of process.stdin) chunks.push(typeof c === "string" ? Buffer.from(c) : c);
  return Buffer.concat(chunks);
}
