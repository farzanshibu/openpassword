/**
 * The extension's language. It follows the browser unless Settings picks another one. The catalogs
 * (@openpassword/core's plus src/locales) are built into dist/locales/<code>.json and only the one in use is loaded:
 * extension pages and the background fetch it here, content scripts ask the background for it.
 */
import { addMessages, getLocale, matchLocale, setLocale, isLocale, type Catalog, type Locale, type LocaleSetting } from "@openpassword/core/i18n/index";

export function resolveLocale(setting: LocaleSetting | undefined): Locale {
  if (isLocale(setting)) return setting;
  const ui = typeof chrome !== "undefined" ? chrome.i18n?.getUILanguage?.() : undefined;
  return matchLocale([...(ui ? [ui] : []), ...(navigator.languages ?? [])]);
}

const loaded = new Map<Locale, Catalog>();

export async function loadMessages(locale: Locale): Promise<Catalog> {
  if (locale === "en") return {};
  let messages = loaded.get(locale);
  if (!messages) {
    try {
      messages = (await (await fetch(chrome.runtime.getURL(`locales/${locale}.json`))).json()) as Catalog;
      loaded.set(locale, messages);
    } catch {
      return {}; // the English text shows
    }
  }
  return messages;
}

export function useMessages(locale: Locale, messages: Catalog): void {
  addMessages(locale, messages);
  setLocale(locale);
}

/** Loads and switches to the language for `setting` (read from storage when not given). */
export async function initI18n(setting?: LocaleSetting): Promise<void> {
  if (setting === undefined) {
    const got = (await chrome.storage.local.get("settings").catch(() => ({}))) as { settings?: { language?: LocaleSetting } };
    setting = got.settings?.language;
  }
  const locale = resolveLocale(setting);
  useMessages(locale, await loadMessages(locale));
  // extension pages only (the background has no document): the right glyphs for Japanese and Chinese
  if (typeof document !== "undefined" && location.protocol.endsWith("-extension:")) document.documentElement.lang = locale;
}

/** For Intl date formatting: English keeps the browser's own format. */
export const dateLocale = (): string | undefined => (getLocale() === "en" ? undefined : getLocale());
