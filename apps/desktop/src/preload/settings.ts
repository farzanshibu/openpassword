/** Preload for the Desktop Settings window (a local page). */
import { contextBridge, ipcRenderer } from "electron";
import { CH } from "../shared/protocol.ts";

const call = (ch: string) => (...args: unknown[]) => ipcRenderer.invoke(ch, ...args);

contextBridge.exposeInMainWorld("prefs", {
  get: call(CH.prefsGet),
  set: call(CH.prefsSet),
  sshKeys: call(CH.prefsSshKeys),
  sshActivity: call(CH.prefsSshActivity),
  clearSshActivity: call(CH.prefsSshActivityClear),
  createSshConfig: call(CH.prefsSshConfigCreate),
  revealSshConfig: call(CH.prefsSshConfigReveal),
  savePublicKey: call(CH.prefsSshPublicKey),
  checkForUpdates: call(CH.prefsCheckUpdates),
  copy: call(CH.prefsCopy),
  openAccessibilitySettings: call(CH.prefsOpenAccessibility),
  changeServer: call(CH.prefsChangeServer),
  onChanged: (fn: () => void) => void ipcRenderer.on(CH.prefsChanged, () => fn()),
});
