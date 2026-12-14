import { Menu, Tray, app, nativeImage } from "electron";
import { appWindow } from "./app-window.ts";
import { pageEvents, vaultState } from "./page-bridge.ts";
import { assetPath } from "./paths.ts";
import { settings, settingsEvents } from "./settings.ts";
import { t } from "@openpassword/core/i18n/index";
import { localeEvents } from "./i18n.ts";

export interface TrayActions {
  open: () => void;
  quickAccess: () => void;
  lock: () => void;
  settings: () => void;
  desktopSettings: () => void;
  quit: () => void;
}

let tray: Tray | null = null;

const shortcutLabel = (a: string) =>
  process.platform === "darwin"
    ? a.replace(/CommandOrControl|CmdOrCtrl|Command|Cmd/g, "⌘").replace(/Shift/g, "⇧").replace(/Alt|Option/g, "⌥").replace(/Control|Ctrl/g, "⌃").replace(/\+/g, "")
    : a.replace(/CommandOrControl|CmdOrCtrl/g, "Ctrl");

export function trayMenuTemplate(a: TrayActions): Electron.MenuItemConstructorOptions[] {
  const st = vaultState();
  const ready = !!settings().serverUrl && !!appWindow();
  return [
    { label: t("Open OpenPassword"), click: a.open },
    { label: `${t("Quick Access")}   ${shortcutLabel(settings().quickAccessShortcut)}`, click: a.quickAccess, enabled: ready },
    { type: "separator" },
    st.phase === "unlocked" ? { label: t("Lock OpenPassword"), click: a.lock } : { label: st.phase === "locked" ? t("Locked") : t("Not signed in"), enabled: false },
    { label: t("Settings…"), click: a.settings, enabled: st.phase === "unlocked" },
    { label: t("Desktop Settings…"), click: a.desktopSettings },
    { type: "separator" },
    { label: t("Quit OpenPassword"), click: a.quit },
  ];
}

export function initTray(a: TrayActions) {
  const icon =
    process.platform === "darwin"
      ? (() => {
          const i = nativeImage.createFromPath(assetPath("trayTemplate.png"));
          i.setTemplateImage(true);
          return i;
        })()
      : nativeImage.createFromPath(assetPath(process.platform === "win32" ? "tray-win.ico" : "tray.png")); // .ico: 16–64 px for every DPI
  tray = new Tray(icon);
  tray.setToolTip("OpenPassword");
  const update = () => tray?.setContextMenu(Menu.buildFromTemplate(trayMenuTemplate(a)));
  update();
  if (process.platform !== "darwin") tray.on("click", a.open);
  pageEvents.on("state", update);
  localeEvents.on("change", update);
  settingsEvents.on("change", update);
  app.on("browser-window-created", update);
}
