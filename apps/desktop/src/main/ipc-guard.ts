import type { BrowserWindow, IpcMainEvent, IpcMainInvokeEvent, WebFrameMain } from "electron";
import { originOf } from "../shared/links.ts";
import { LOCAL_ORIGIN } from "./local-pages.ts";

type AnyEvent = IpcMainEvent | IpcMainInvokeEvent;

const frameUrl = (f: WebFrameMain | null | undefined) => {
  try {
    return f?.url ?? "";
  } catch {
    return ""; // frame already gone
  }
};

/** The message came from the top frame of this window, showing a page of this origin. */
export function fromWindowOrigin(e: AnyEvent, win: BrowserWindow | null, origin: string | null): boolean {
  if (!win || win.isDestroyed() || !origin) return false;
  if (e.sender !== win.webContents || e.senderFrame !== e.sender.mainFrame) return false;
  return originOf(frameUrl(e.senderFrame)) === origin;
}

/** The message came from the top frame of one of the app's own local pages (opw-local://renderer/<page>.html). */
export function fromLocalPage(e: AnyEvent, win: BrowserWindow | null, page: string): boolean {
  if (!win || win.isDestroyed()) return false;
  if (e.sender !== win.webContents || e.senderFrame !== e.sender.mainFrame) return false;
  const url = frameUrl(e.senderFrame);
  if (!url.startsWith(`${LOCAL_ORIGIN}/`)) return false;
  return new URL(url).pathname === `/${page}.html`;
}
