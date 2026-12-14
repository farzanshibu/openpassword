/**
 * Translation runtime shared by every app.
 *
 * The English text is the key (gettext style): `t("Save")`, `t("Signed in as {email}", { email })`. A missing
 * translation therefore shows correct English rather than an identifier. Counted text uses `tn(one, other, count)`;
 * its catalog entry is keyed by the English `other` form and holds the language's CLDR plural categories.
 */

export const LOCALES = [
  { code: "en", name: "English" },
  { code: "es", name: "Español" },
  { code: "fr", name: "Français" },
  { code: "de", name: "Deutsch" },
  { code: "pt-BR", name: "Português (Brasil)" },
  { code: "ja", name: "日本語" },
  { code: "zh-CN", name: "简体中文" },
] as const;

export type Locale = (typeof LOCALES)[number]["code"];
/** "system" follows the browser or device. */
export type LocaleSetting = Locale | "system";

export type PluralForms = Partial<Record<"zero" | "one" | "two" | "few" | "many" | "other", string>>;
export type Catalog = Record<string, string | PluralForms>;
export type Vars = Record<string, string | number>;

const catalogs = new Map<Locale, Catalog>();
const listeners = new Set<() => void>();
let current: Locale = "en";

export const isLocale = (v: unknown): v is Locale => LOCALES.some((l) => l.code === v);

/** The best supported language for the browser's or device's preference list (e.g. navigator.languages). */
export function matchLocale(preferred: readonly string[]): Locale {
  for (const tag of preferred) {
    const lower = tag.toLowerCase().replace(/_/g, "-");
    const exact = LOCALES.find((l) => l.code.toLowerCase() === lower);
    if (exact) return exact.code;
    const [lang] = lower.split("-");
    if (lang === "zh") {
      // only Simplified Chinese is translated: don't hand it to Traditional Chinese readers
      // (an explicit script decides over the region: zh-Hans-HK reads Simplified)
      if (!/-hans\b/.test(lower) && /-(tw|hk|mo|hant)\b/.test(lower)) continue;
      return "zh-CN";
    }
    if (lang === "pt") return "pt-BR";
    const byLanguage = LOCALES.find((l) => l.code === lang);
    if (byLanguage) return byLanguage.code;
  }
  return "en";
}

export function addMessages(locale: Locale, ...sources: Catalog[]): void {
  catalogs.set(locale, Object.assign({}, catalogs.get(locale), ...sources));
}

export const getLocale = (): Locale => current;

export function setLocale(locale: Locale): void {
  if (locale === current) return;
  current = locale;
  for (const l of listeners) l();
}

export function onLocaleChange(listener: () => void): () => void {
  listeners.add(listener);
  return () => listeners.delete(listener);
}

/** Marks text kept in a table so the catalog check finds it; translate it with t() where it is shown. */
export const msg = <T extends string>(text: T): T => text;

const fill = (text: string, vars?: Vars): string => (vars ? text.replace(/\{(\w+)\}/g, (whole, name: string) => (Object.hasOwn(vars, name) ? String(vars[name]) : whole)) : text);

export function t(key: string, vars?: Vars): string {
  const found = current === "en" ? undefined : catalogs.get(current)?.[key];
  return fill(typeof found === "string" ? found : key, vars);
}

/** Some JavaScript engines on phones ship without Intl.PluralRules. */
function pluralCategory(locale: Locale, count: number): keyof PluralForms {
  if (typeof Intl !== "undefined" && typeof Intl.PluralRules === "function") return new Intl.PluralRules(locale).select(count) as keyof PluralForms;
  if (locale === "ja" || locale === "zh-CN") return "other";
  if ((locale === "fr" || locale === "pt-BR") && count >= 0 && count < 2) return "one";
  return count === 1 ? "one" : "other";
}

/** Counted text: `tn("{count} item", "{count} items", n)`. `count` is filled in automatically. */
export function tn(one: string, other: string, count: number, vars?: Vars): string {
  const all = { count, ...vars };
  const found = current === "en" ? undefined : catalogs.get(current)?.[other];
  if (found && typeof found === "object") {
    const form = found[pluralCategory(current, count)] ?? found.other;
    if (form) return fill(form, all);
  }
  return fill(count === 1 ? one : other, all);
}
