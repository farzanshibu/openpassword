import { getLocale } from "@openpassword/core";

/**
 * The locale dates and numbers are formatted in: the chosen language, keeping the browser's regional variant
 * when it is the same language (en-GB, de-CH…).
 */
export function uiLocale(): string {
  const chosen = getLocale();
  const browser = typeof navigator === "undefined" ? "" : navigator.language;
  return browser === chosen || browser?.startsWith(`${chosen}-`) ? browser : chosen;
}

export const formatNumber = (n: number, options?: Intl.NumberFormatOptions): string => n.toLocaleString(uiLocale(), options);

/** "a, b and c" in the chosen language. */
export const formatList = (parts: string[]): string => new Intl.ListFormat(getLocale(), { type: "conjunction" }).format(parts);

/** A label ("Administrator") used inside a sentence: lower-cased in English; other languages keep their own casing. */
export const inSentence = (label: string): string => (getLocale() === "en" ? label.toLowerCase() : label);
