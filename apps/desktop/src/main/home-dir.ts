import os from "node:os";
import path from "node:path";
import { app } from "electron";
import { isTestMode } from "./env.ts";

/**
 * ~/.openpassword: the sockets, the SSH agent's configuration and saved public keys. Tests never touch the person's:
 * they use OPENPASSWORD_DESKTOP_TEST_HOME, or a folder in the test's data folder.
 */
export function openPasswordDir(): string {
  if (isTestMode()) return process.env.OPENPASSWORD_DESKTOP_TEST_HOME || path.join(app.getPath("userData"), "dot-openpassword");
  return path.join(os.homedir(), ".openpassword");
}

/** ~/.ssh, or a folder in the test's data folder (never the person's in tests). */
export function sshDir(): string {
  if (isTestMode()) return process.env.OPENPASSWORD_DESKTOP_TEST_SSH_DIR || path.join(app.getPath("userData"), "dot-ssh");
  return path.join(os.homedir(), ".ssh");
}
