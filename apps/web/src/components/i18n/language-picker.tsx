"use client";
import { useSyncExternalStore } from "react";
import { LOCALES, onLocaleChange, t, type LocaleSetting } from "@openpassword/core";
import { Globe } from "lucide-react";
import { cx } from "@/components/ui";
import { chooseLocale, localeSetting } from "@/lib/i18n";

/** "System default" or one of the translated languages, each named in itself. */
export function LanguagePicker({ className }: { className?: string }) {
  const setting = useSyncExternalStore<LocaleSetting>(onLocaleChange, localeSetting, () => "system");
  return (
    <label className={cx("flex items-center gap-1.5 text-fg2", className)}>
      <Globe size={14} aria-hidden />
      <select
        aria-label={t("Language")}
        data-testid="language-picker"
        value={setting}
        onChange={(e) => void chooseLocale(e.target.value as LocaleSetting)}
        className="h-8 max-w-[180px] rounded-md bg-input px-2 text-[13px] text-fg ring-1 ring-line outline-none focus-visible:ring-2 focus-visible:ring-accent"
      >
        <option value="system">{t("System default")}</option>
        {LOCALES.map((l) => (
          <option key={l.code} value={l.code} lang={l.code}>
            {l.name}
          </option>
        ))}
      </select>
    </label>
  );
}
