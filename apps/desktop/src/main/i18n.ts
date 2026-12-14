/**
 * The desktop app's language: the one the web app in the app window is shown in, else the system's. The web app
 * says so through <html lang> (see preload/app.ts).
 */
import { EventEmitter } from "node:events";
import { app } from "electron";
import { getLocale, matchLocale, setLocale, type Locale } from "@openpassword/core/i18n/index";
import { loadCatalogs } from "../shared/catalogs.ts";
import { testLocale } from "./env.ts";

/** "change" after the language changed: menus and the local windows are rebuilt */
export const localeEvents = new EventEmitter();

let fromPage: Locale | null = null;

function apply() {
  const next = fromPage ?? matchLocale(testLocale() ? [testLocale()!] : app.getPreferredSystemLanguages());
  if (next === getLocale()) return;
  setLocale(next);
  localeEvents.emit("change");
}

/** Call once the app is ready. */
export function initLocale() {
  loadCatalogs();
  apply();
}

/** the language the web app set on its page (null: another server, so back to the system's) */
export function setPageLocale(tag: string | null) {
  fromPage = tag ? matchLocale([tag]) : null;
  apply();
}
