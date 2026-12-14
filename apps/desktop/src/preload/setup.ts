/** Preload for the first-run window (a local page). */
import { contextBridge, ipcRenderer } from "electron";
import { CH } from "../shared/protocol.ts";

contextBridge.exposeInMainWorld("setup", {
  info: () => ipcRenderer.invoke(CH.setupInfo),
  useServer: (url: string) => ipcRenderer.invoke(CH.setupUseServer, url),
  useCode: (code: string | null) => ipcRenderer.invoke(CH.setupUseCode, code),
  readClipboard: () => ipcRenderer.invoke(CH.setupReadClipboard),
  cancel: () => ipcRenderer.invoke(CH.setupCancel),
});
