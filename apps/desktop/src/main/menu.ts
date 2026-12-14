import { Menu, app } from "electron";
import { getLocale, t } from "@openpassword/core/i18n/index";

export interface MenuActions {
  settings: () => void;
  desktopSettings: () => void;
  checkForUpdates: () => void;
  changeServer: () => void;
  quickAccess: () => void;
  lock: () => void;
  accessibility: () => void;
}

/** The application menu. Edit/View/Window roles give the standard shortcuts (copy, paste, zoom, full screen). */
export function buildAppMenu(a: MenuActions) {
  const mac = process.platform === "darwin";
  const dev = !app.isPackaged;
  const english = getLocale() === "en";
  /** Electron writes its role items in English: in other languages they need a label */
  const role = (name: NonNullable<Electron.MenuItemConstructorOptions["role"]>, label: string): Electron.MenuItemConstructorOptions => (english ? { role: name } : { role: name, label });
  const sep: Electron.MenuItemConstructorOptions = { type: "separator" };
  const vault: Electron.MenuItemConstructorOptions[] = [
    { label: t("Quick Access"), click: a.quickAccess },
    { label: t("Lock"), accelerator: "CmdOrCtrl+Shift+L", click: a.lock },
  ];
  const editMenu: Electron.MenuItemConstructorOptions = english
    ? { role: "editMenu" }
    : {
        label: t("Edit"),
        submenu: [role("undo", t("Undo")), role("redo", t("Redo")), sep, role("cut", t("Cut")), role("copy", t("Copy")), role("paste", t("Paste")), ...(mac ? [role("pasteAndMatchStyle", t("Paste and Match Style"))] : []), role("delete", t("Delete")), ...(mac ? [] : [sep]), role("selectAll", t("Select All"))],
      };
  const windowMenu: Electron.MenuItemConstructorOptions = english
    ? { role: "windowMenu" }
    : { role: "windowMenu", label: t("Window"), submenu: [role("minimize", t("Minimize")), role("zoom", t("Zoom")), ...(mac ? [sep, role("front", t("Bring All to Front"))] : [role("close", t("Close"))])] };
  const template: Electron.MenuItemConstructorOptions[] = [
    ...(mac
      ? [
          {
            label: "OpenPassword",
            submenu: [
              role("about", t("About {app}", { app: app.name })),
              { type: "separator" },
              { label: t("Settings…"), accelerator: "Cmd+,", click: a.settings },
              { label: t("Desktop Settings…"), accelerator: "Cmd+Alt+,", click: a.desktopSettings },
              { label: t("Check for Updates…"), click: a.checkForUpdates },
              { label: t("Change Server…"), click: a.changeServer },
              { type: "separator" },
              role("services", t("Services")),
              { type: "separator" },
              role("hide", t("Hide {app}", { app: app.name })),
              role("hideOthers", t("Hide Others")),
              role("unhide", t("Show All")),
              { type: "separator" },
              role("quit", t("Quit {app}", { app: app.name })),
            ] as Electron.MenuItemConstructorOptions[],
          },
        ]
      : [
          {
            label: t("File"),
            submenu: [
              { label: t("Settings…"), accelerator: "Ctrl+,", click: a.settings },
              { label: t("Desktop Settings…"), accelerator: "Ctrl+Alt+,", click: a.desktopSettings },
              { label: t("Check for Updates…"), click: a.checkForUpdates },
              { label: t("Change Server…"), click: a.changeServer },
              { type: "separator" },
              role("quit", t("Exit")),
            ] as Electron.MenuItemConstructorOptions[],
          },
        ]),
    editMenu,
    {
      label: t("View"),
      submenu: [
        role("reload", t("Reload")),
        ...(dev ? [role("forceReload", t("Force Reload")), role("toggleDevTools", t("Toggle Developer Tools"))] : []),
        { type: "separator" },
        role("resetZoom", t("Actual Size")),
        role("zoomIn", t("Zoom In")),
        role("zoomOut", t("Zoom Out")),
        { type: "separator" },
        role("togglefullscreen", t("Toggle Full Screen")),
      ],
    },
    { label: t("Vault"), submenu: vault },
    windowMenu,
    ...(mac ? [{ ...role("help", t("Help")), submenu: [{ label: t("Allow Filling into Other Apps…"), click: a.accessibility }] }] : []),
  ];
  Menu.setApplicationMenu(Menu.buildFromTemplate(template));
}
