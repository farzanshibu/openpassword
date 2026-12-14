"use client";
import { Fragment, useEffect, useState, type ReactNode } from "react";
import { getLocale, onLocaleChange, type Locale } from "@openpassword/core";
import { Logo } from "@/components/icons/logo";
import { loadLocale, wantedLocale } from "@/lib/i18n";

/**
 * Shows the app in the chosen language. English renders on the server as written. Other languages render only in
 * the browser, once their catalog has arrived: the server can't switch languages per request, and both sides then
 * agree when React takes over. A language change remounts the page (the unlocked vault lives outside React).
 */
export function LocaleProvider({ locale, children }: { locale: Locale; children: ReactNode }) {
  const [shown, setShown] = useState<Locale | null>(locale === "en" ? "en" : null);
  useEffect(() => {
    const stop = onLocaleChange(() => setShown(getLocale()));
    // the browser decides: a page shell saved for offline use may have been rendered for another language
    loadLocale(wantedLocale()).then(
      () => setShown(getLocale()),
      (e) => {
        console.warn("OpenPassword: couldn't load the language", e);
        setShown(getLocale());
      },
    );
    return stop;
  }, []);
  if (!shown) {
    return (
      <div className="flex h-dvh items-center justify-center bg-app">
        <div className="animate-pulse">
          <Logo size={48} />
        </div>
      </div>
    );
  }
  return <Fragment key={shown}>{children}</Fragment>;
}
