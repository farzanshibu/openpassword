import "server-only";
import { cache } from "react";
import { cookies, headers } from "next/headers";
import type { Metadata } from "next";
import { isLocale, matchLocale, type Locale } from "@openpassword/core";
import { LOCALE_COOKIE } from "@/lib/locale-cookie";

/**
 * The language of a page request. The server never switches the shared translation runtime (it serves every
 * language at once): it only needs `<html lang>` and page titles, which it looks up directly here.
 */

/** Accept-Language → the tags, most wanted first. */
function acceptedLanguages(header: string): string[] {
  return header
    .split(",")
    .map((part) => {
      const [tag, ...params] = part.trim().split(";");
      const q = params.map((p) => /^\s*q=([\d.]+)/.exec(p)?.[1]).find(Boolean);
      return { tag, q: q ? Number(q) : 1 };
    })
    .filter((l) => l.tag && l.tag !== "*" && l.q > 0)
    .sort((a, b) => b.q - a.q)
    .map((l) => l.tag);
}

export const requestLocale = cache(async (): Promise<Locale> => {
  const chosen = (await cookies()).get(LOCALE_COOKIE)?.value;
  if (isLocale(chosen)) return chosen;
  return matchLocale(acceptedLanguages((await headers()).get("accept-language") ?? ""));
});

async function translator(): Promise<(text: string) => string> {
  const locale = await requestLocale();
  if (locale === "en") return (text) => text;
  const catalog = (await import(`@/locales/${locale}.json`)).default as Record<string, unknown>;
  return (text) => (typeof catalog[text] === "string" ? (catalog[text] as string) : text);
}

/** `export const generateMetadata = () => pageMetadata(msg("Sign in"))` */
export async function pageMetadata(title: string, extra: Metadata = {}): Promise<Metadata> {
  return { title: (await translator())(title), ...extra };
}

export async function translated(text: string): Promise<string> {
  return (await translator())(text);
}
