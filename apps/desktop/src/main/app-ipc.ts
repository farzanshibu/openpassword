import { ipcMain, type IpcMainEvent, type IpcMainInvokeEvent } from "electron";
import { CH, type DesktopSettingsView } from "../shared/protocol.ts";
import { appWindow } from "./app-window.ts";
import { accessibilityStatus, openAccessibilitySettings } from "./autotype.ts";
import { ackPending, autofillStatus, clearAutofill, listPending, openAutofillSettings, readAutofillHeader, writeAutofillFile } from "./autofill.ts";
import { biometricStatus, disableBiometric, enableBiometric, unlockWithBiometric } from "./biometric.ts";
import { copySecret } from "./clipboard.ts";
import { fromWindowOrigin } from "./ipc-guard.ts";
import { loginItemSupported } from "./login-item.ts";
import { shortcutRegistered, showQuickAccess } from "./quick-access.ts";
import { showSettingsWindow } from "./settings-window.ts";
import { patchSettings, settings } from "./settings.ts";
import { PAGE_SETTINGS } from "../shared/settings.ts";
import { setPageLocale } from "./i18n.ts";

export function settingsView(): DesktopSettingsView {
  const s = settings();
  return { ...s, launchAtLoginSupported: loginItemSupported(), shortcutRegistered: shortcutRegistered() };
}

/**
 * The desktop bridge's handlers (see src/preload/app.ts). Each one only answers the top frame of the app window
 * while it shows the configured server.
 */
export function registerAppIpc() {
  const origin = () => settings().serverUrl;
  const allowed = (e: IpcMainEvent | IpcMainInvokeEvent) => fromWindowOrigin(e, appWindow(), origin());
  const handle = (channel: string, fn: (...args: unknown[]) => unknown) =>
    ipcMain.handle(channel, (e, ...args) => {
      if (!allowed(e)) throw new Error("Not allowed");
      return fn(...args);
    });

  handle(CH.bioStatus, (userId) => biometricStatus(origin(), userId));
  handle(CH.bioEnable, (userId, key) => enableBiometric(origin()!, userId, key));
  handle(CH.bioUnlock, (userId) => unlockWithBiometric(origin()!, userId));
  handle(CH.bioDisable, (userId) => disableBiometric(origin()!, userId));
  handle(CH.settingsGet, () => settingsView());
  handle(CH.settingsSet, (patch) => {
    patchSettings(patch, PAGE_SETTINGS);
    return settingsView();
  });
  handle(CH.accessibility, () => accessibilityStatus());
  handle(CH.accessibilityOpen, () => openAccessibilitySettings());
  handle(CH.autofillStatus, (userId) => autofillStatus(origin(), userId));
  handle(CH.autofillRead, (userId) => readAutofillHeader(origin(), userId));
  handle(CH.autofillWrite, (file) => writeAutofillFile(origin(), file));
  handle(CH.autofillClear, (userId) => clearAutofill(origin(), userId));
  handle(CH.autofillPending, () => listPending());
  handle(CH.autofillAck, (ids) => ackPending(ids));
  handle(CH.autofillOpenSettings, () => openAutofillSettings());
  // Sensitive copies from the vault page: the main process clears them on time even when no window has focus.
  handle(CH.copySecret, (text, clearSeconds) => {
    if (typeof text !== "string" || text.length > 100_000) throw new Error("Invalid value");
    const secs = typeof clearSeconds === "number" && Number.isFinite(clearSeconds) ? Math.min(Math.max(0, Math.round(clearSeconds)), 3600) : 90;
    return copySecret(text, secs);
  });
  ipcMain.on(CH.pageLang, (e, tag) => {
    if (allowed(e) && typeof tag === "string" && tag.length < 36) setPageLocale(tag);
  });
  ipcMain.on(CH.openDesktopSettings, (e) => {
    if (allowed(e)) showSettingsWindow();
  });
  ipcMain.on(CH.openQuickAccess, (e) => {
    if (allowed(e)) void showQuickAccess();
  });
}
