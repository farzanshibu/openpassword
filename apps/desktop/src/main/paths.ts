import path from "node:path";
import { app } from "electron";

/** Files inside the app (apps/desktop in development, app.asar when packaged). */
export const appFile = (...p: string[]) => path.join(app.getAppPath(), ...p);
export const preloadPath = (name: string) => appFile("dist", "preload", `${name}.js`);
export const assetPath = (name: string) => appFile("assets", name);
