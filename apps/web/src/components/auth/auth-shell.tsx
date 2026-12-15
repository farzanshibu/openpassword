"use client";
import type { ReactNode } from "react";
import { Logo } from "@/components/icons/logo";
import { LanguagePicker } from "@/components/i18n/language-picker";

/** Centered card layout used by sign in, sign up and the lock screen. */
/** `languagePicker`: on the first screen of signing in or up (choosing a language redraws the page). */
export function AuthShell({ children, wide, footer, languagePicker }: { children: ReactNode; wide?: boolean; footer?: ReactNode; languagePicker?: boolean }) {
  return (
    <div className="flex h-dvh flex-col overflow-y-auto bg-app">
      <header className="flex items-center gap-2 px-6 py-5">
        <Logo size={26} />
        <span className="text-[16px] font-semibold tracking-tight">OpenPassword</span>
        {languagePicker && <LanguagePicker className="ml-auto" />}
      </header>
      <main className="flex flex-1 items-start justify-center px-4 pb-16 pt-[4vh] sm:items-center sm:pt-0">
        <div className={`animate-rise w-full ${wide ? "max-w-[640px]" : "max-w-[420px]"} rounded-2xl bg-pane p-7 shadow-pop ring-1 ring-line sm:p-9`}>{children}</div>
      </main>
      {footer && <footer className="pb-6 text-center text-[13px] text-fg2">{footer}</footer>}
    </div>
  );
}
