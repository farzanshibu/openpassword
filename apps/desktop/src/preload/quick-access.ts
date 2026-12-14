/** Preload for the Quick Access window (a local page): a narrow API to the main process. */
import { contextBridge, ipcRenderer } from "electron";
import { CH } from "../shared/protocol.ts";

const call = (ch: string) => (...args: unknown[]) => ipcRenderer.invoke(ch, ...args);

contextBridge.exposeInMainWorld("quickAccess", {
  info: call(CH.qaInfo),
  search: call(CH.qaSearch),
  copy: call(CH.qaCopy),
  type: call(CH.qaType),
  fill: call(CH.qaFill),
  openWebsite: call(CH.qaOpenWebsite),
  openItem: call(CH.qaOpenItem),
  generatePassword: call(CH.qaGenerate),
  saveLogin: call(CH.qaSaveLogin),
  unlockWithPassword: call(CH.qaUnlockPassword),
  unlockWithBiometrics: call(CH.qaUnlockBiometric),
  openApp: call(CH.qaOpenApp),
  hide: call(CH.qaHide),
  openAccessibilitySettings: call(CH.qaOpenAccessibility),
  icons: call(CH.qaIcons),
  onShown: (fn: () => void) => void ipcRenderer.on(CH.qaShown, () => fn()),
  onStateChanged: (fn: () => void) => void ipcRenderer.on(CH.qaStateChanged, () => fn()),
});
