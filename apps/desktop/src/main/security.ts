import { app, session, shell } from "electron";
import { decideNavigation, isSameOrigin } from "../shared/links.ts";

/**
 * App-wide hardening, applied to every web page the app creates:
 *  - no <webview>, no new windows (links that try open in the default browser instead),
 *  - permission requests denied except clipboard writes from the configured server,
 *  - no device (USB/HID/serial/Bluetooth) or screen-capture access,
 *  - certificate errors are never bypassed (Electron's default: the load fails).
 * Per-window navigation rules live with each window (app-window.ts, quick-access.ts, setup-window.ts).
 */
export function openExternally(url: string) {
  if (decideNavigation(url, null) === "external") void shell.openExternal(url);
}

export function hardenApp(getOrigin: () => string | null) {
  app.on("web-contents-created", (_e, contents) => {
    contents.on("will-attach-webview", (e) => e.preventDefault());
    contents.setWindowOpenHandler(({ url }) => {
      openExternally(url);
      return { action: "deny" };
    });
    // Subframes: the vault doesn't use any; never let one leave the server's origin.
    contents.on("will-frame-navigate", (e) => {
      if (!e.isMainFrame && !isSameOrigin(e.url, getOrigin())) e.preventDefault();
    });
  });
  // A page asking for a certificate exception gets the default behaviour: the load fails.
  app.on("certificate-error", (_e, _wc, _url, _err, _cert, callback) => callback(false));
  app.on("select-client-certificate", (e, _wc, _url, _list, callback) => {
    e.preventDefault();
    callback();
  });
  app.on("login", (e) => e.preventDefault()); // HTTP auth prompts: not supported, fail closed

  void app.whenReady().then(() => hardenSession(getOrigin));
}

function hardenSession(getOrigin: () => string | null) {
  const ses = session.defaultSession;
  const allowed = (permission: string, url: string) => (permission === "clipboard-sanitized-write" || permission === "fullscreen") && isSameOrigin(url, getOrigin());
  ses.setPermissionRequestHandler((_wc, permission, callback, details) => callback(allowed(permission, details.requestingUrl)));
  ses.setPermissionCheckHandler((_wc, permission, requestingOrigin) => allowed(permission, requestingOrigin));
  ses.setDevicePermissionHandler(() => false);
  ses.setDisplayMediaRequestHandler((_req, callback) => callback({}));
  ses.on("select-hid-device", (e, _d, cb) => (e.preventDefault(), cb()));
  ses.on("select-serial-port", (e, _list, _wc, cb) => (e.preventDefault(), cb("")));
  ses.on("select-usb-device", (e, _d, cb) => (e.preventDefault(), cb()));
}
