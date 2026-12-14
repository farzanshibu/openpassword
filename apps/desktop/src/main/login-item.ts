import { mkdirSync, rmSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { app } from "electron";

/**
 * "Open at login". Only the installed app registers itself (a development build would register the Electron
 * binary instead). Linux has no API for it, so a freedesktop autostart entry is written.
 */
export const loginItemSupported = () => app.isPackaged && ["darwin", "win32", "linux"].includes(process.platform);

/** The app was started by the login item (Windows/Linux pass --hidden; macOS reports it). */
export function launchedAtLogin(): boolean {
  if (process.argv.includes("--hidden")) return true;
  if (process.platform === "darwin" && app.isPackaged) {
    try {
      return app.getLoginItemSettings().wasOpenedAtLogin === true;
    } catch {
      return false;
    }
  }
  return false;
}

export function applyLoginItem(on: boolean) {
  if (!loginItemSupported()) return;
  if (process.platform === "linux") {
    const dir = path.join(process.env.XDG_CONFIG_HOME || path.join(os.homedir(), ".config"), "autostart");
    const file = path.join(dir, "openpassword.desktop");
    if (!on) return rmSync(file, { force: true });
    const exe = process.env.APPIMAGE || process.execPath;
    mkdirSync(dir, { recursive: true });
    writeFileSync(file, ["[Desktop Entry]", "Type=Application", "Name=OpenPassword", `Exec="${exe.replace(/"/g, '\\"')}" --hidden`, "X-GNOME-Autostart-enabled=true", ""].join("\n"));
    return;
  }
  app.setLoginItemSettings({ openAtLogin: on, args: process.platform === "win32" ? ["--hidden"] : [] });
}
