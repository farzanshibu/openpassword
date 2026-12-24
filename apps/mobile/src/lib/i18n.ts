/**
 * Translations for the mobile app: the runtime is @openpassword/core's (English text is the key). The app follows the device
 * language unless one is chosen in Settings → Language; the choice is also handed to the native side (iOS AutoFill
 * extension, Android autofill service / passkey provider), which has its own string tables.
 */
import { getLocales } from "expo-localization";
import { addMessages, matchLocale, msg, setLocale, type Catalog, type Locale, type LocaleSetting } from "@openpassword/core";
import coreDe from "@openpassword/core/locales/de.json";
import coreEs from "@openpassword/core/locales/es.json";
import coreFr from "@openpassword/core/locales/fr.json";
import coreJa from "@openpassword/core/locales/ja.json";
import corePt from "@openpassword/core/locales/pt-BR.json";
import coreZh from "@openpassword/core/locales/zh-CN.json";
import de from "@/locales/de.json";
import es from "@/locales/es.json";
import fr from "@/locales/fr.json";
import ja from "@/locales/ja.json";
import pt from "@/locales/pt-BR.json";
import zh from "@/locales/zh-CN.json";
import Native from "../../modules/opw-autofill";

addMessages("de", coreDe as Catalog, de as Catalog);
addMessages("es", coreEs as Catalog, es as Catalog);
addMessages("fr", coreFr as Catalog, fr as Catalog);
addMessages("ja", coreJa as Catalog, ja as Catalog);
addMessages("pt-BR", corePt as Catalog, pt as Catalog);
addMessages("zh-CN", coreZh as Catalog, zh as Catalog);

let chosen: Locale | undefined;

/**
 * Switches the language to the setting. `_device` is only there so that a component re-runs this when the device's
 * languages change (the list is read fresh: it changes when an in-app choice is removed).
 */
export function applyLanguage(setting: LocaleSetting, _device?: unknown): Locale {
  chosen = setting === "system" ? undefined : setting;
  const locale = chosen ?? matchLocale(getLocales().map((l) => l.languageTag));
  setLocale(locale);
  return locale;
}

/** The person picked a language (or "system") in Settings. */
export async function chooseLanguage(setting: LocaleSetting) {
  await Native?.setLanguage?.(setting === "system" ? null : setting)?.catch?.(() => {});
  applyLanguage(setting);
}

/** For Date#toLocale…String: the chosen language, or undefined to keep the device's own format. */
export const dateLocale = (): string | undefined => chosen;

/** Template menu choices that @openpassword/core's catalogs don't carry: marked so that the catalog check asks for them here. */
export const MENU_CHOICES = [
  msg("Female"), msg("Male"), msg("Non-binary"), msg("other"), msg("Checking"), msg("Savings"), msg("Line of Credit"),
  msg("Money Market"), msg("Hardware"), msg("Software"), msg("Paper"), msg("Exchange"),
];

export { builtIn } from "./labels";
