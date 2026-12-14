"use client";
/**
 * The web app's language: a cookie ("System default" = none) so the server can read it, the catalogs loaded one
 * language at a time, and the switch. See docs/localization.md.
 */
import { addMessages, isLocale, matchLocale, setLocale, type Catalog, type Locale, type LocaleSetting } from "@openpassword/core";
import { keepLoadedFiles } from "@/components/offline/service-worker";
import { LOCALE_COOKIE } from "./locale-cookie";

type Loaded = [{ default: unknown }, { default: unknown }];

const CATALOGS: Record<Exclude<Locale, "en">, () => Promise<Loaded>> = {
  es: () => Promise.all([import("@openpassword/core/locales/es.json"), import("@/locales/es.json")]),
  fr: () => Promise.all([import("@openpassword/core/locales/fr.json"), import("@/locales/fr.json")]),
  de: () => Promise.all([import("@openpassword/core/locales/de.json"), import("@/locales/de.json")]),
  "pt-BR": () => Promise.all([import("@openpassword/core/locales/pt-BR.json"), import("@/locales/pt-BR.json")]),
  ja: () => Promise.all([import("@openpassword/core/locales/ja.json"), import("@/locales/ja.json")]),
  "zh-CN": () => Promise.all([import("@openpassword/core/locales/zh-CN.json"), import("@/locales/zh-CN.json")]),
};

export function localeSetting(): LocaleSetting {
  if (typeof document === "undefined") return "system";
  const value = document.cookie.split("; ").find((c) => c.startsWith(`${LOCALE_COOKIE}=`))?.slice(LOCALE_COOKIE.length + 1);
  return isLocale(value) ? value : "system";
}

/** The language to show: the chosen one, otherwise the browser's. */
export function wantedLocale(): Locale {
  const setting = localeSetting();
  return setting === "system" ? matchLocale(navigator.languages) : setting;
}

let wanted: Locale | null = null;

export async function loadLocale(locale: Locale): Promise<void> {
  wanted = locale;
  if (locale !== "en") {
    const [core, web] = await CATALOGS[locale]();
    addMessages(locale, core.default as Catalog, web.default as Catalog);
    void keepLoadedFiles(); // so the language is there without the server too
  }
  if (wanted !== locale) return; // another one was picked meanwhile
  setLocale(locale);
  document.documentElement.lang = locale;
}

export async function chooseLocale(setting: LocaleSetting): Promise<void> {
  const secure = location.protocol === "https:" ? "; Secure" : "";
  document.cookie = `${LOCALE_COOKIE}=${setting === "system" ? "" : setting}; Path=/; SameSite=Lax; Max-Age=${setting === "system" ? 0 : 31536000}${secure}`;
  await loadLocale(wantedLocale());
}
