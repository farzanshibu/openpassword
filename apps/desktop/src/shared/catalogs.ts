/**
 * The translation catalogs: @openpassword/core's plus the desktop app's own (src/locales). Only the main process and the
 * local pages import this; shared modules just call t().
 */
import { addMessages, type Catalog, type Locale } from "@openpassword/core/i18n/index";
import coreDe from "@openpassword/core/locales/de.json";
import coreEs from "@openpassword/core/locales/es.json";
import coreFr from "@openpassword/core/locales/fr.json";
import coreJa from "@openpassword/core/locales/ja.json";
import corePt from "@openpassword/core/locales/pt-BR.json";
import coreZh from "@openpassword/core/locales/zh-CN.json";
import de from "../locales/de.json";
import es from "../locales/es.json";
import fr from "../locales/fr.json";
import ja from "../locales/ja.json";
import pt from "../locales/pt-BR.json";
import zh from "../locales/zh-CN.json";

const ALL: [Locale, Catalog, Catalog][] = [
  ["es", coreEs, es],
  ["fr", coreFr, fr],
  ["de", coreDe, de],
  ["pt-BR", corePt, pt],
  ["ja", coreJa, ja],
  ["zh-CN", coreZh, zh],
];

export function loadCatalogs(): void {
  for (const [locale, core, own] of ALL) addMessages(locale, core, own);
}
