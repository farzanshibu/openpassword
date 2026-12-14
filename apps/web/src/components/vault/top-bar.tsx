"use client";
import { forwardRef } from "react";
import { HelpCircle, Menu as MenuIcon, PanelLeft, Plus, Search, X, KeyRound, CloudOff } from "lucide-react";
import { Hint, IconButton, Kbd, cx, modKey } from "@/components/ui";
import { Menu } from "@/components/ui/menu";
import { setPrefs, usePrefs } from "@/lib/prefs";
import { useVault } from "@/lib/vault";
import { ui, useUI } from "./ui-store";
import { t } from "@openpassword/core";

export const TopBar = forwardRef<HTMLInputElement>(function TopBar(_, searchRef) {
  const query = useUI((s) => s.query);
  const me = useVault((s) => s.me)!;
  const account = useVault((s) => s.account)!;
  const syncError = useVault((s) => s.syncError);
  const offline = useVault((s) => s.offline);
  const collapsed = usePrefs((p) => p.sidebarCollapsed);
  const scope = account.type === "individual" ? me.name : account.name;
  return (
    <header className="no-print flex h-[46px] shrink-0 items-center gap-2 bg-app px-2.5">
      <span className="hidden md:contents">
        <IconButton label={collapsed ? t("Show sidebar") : t("Hide sidebar")} onClick={() => setPrefs({ sidebarCollapsed: !collapsed })}>
          <PanelLeft size={18} />
        </IconButton>
      </span>
      <span className="contents md:hidden">
        <IconButton label={t("Menu")} onClick={() => ui.set({ mobilePane: "sidebar" })}>
          <MenuIcon size={18} />
        </IconButton>
      </span>
      <div className="flex min-w-0 flex-1 justify-center">
        <label className={cx("relative flex h-[30px] w-full max-w-[740px] items-center rounded-lg bg-input ring-1 ring-line-strong/60 focus-within:ring-2 focus-within:ring-accent")}>
          <Search size={16} className="pointer-events-none absolute left-2.5 text-fg2" />
          <input
            ref={searchRef}
            value={query}
            onChange={(e) => ui.set({ query: e.target.value, selection: [], mobilePane: "list" })}
            onKeyDown={(e) => {
              if (e.key === "Escape") {
                ui.set({ query: "" });
                (e.target as HTMLInputElement).blur();
              }
              if (e.key === "ArrowDown") {
                e.preventDefault();
                document.querySelector<HTMLElement>("[data-item-row]")?.focus();
              }
            }}
            placeholder={t("Search in {scope}", { scope })}
            aria-label={t("Search")}
            className="h-full w-full bg-transparent pl-8 pr-14 text-[14px] outline-none placeholder:text-fg2"
          />
          {query ? (
            <button aria-label={t("Clear search")} onClick={() => ui.set({ query: "" })} className="absolute right-2 rounded-full p-0.5 text-fg2 hover:text-fg">
              <X size={14} />
            </button>
          ) : (
            <span className="pointer-events-none absolute right-2.5 hidden text-[11.5px] text-fg3 sm:block">{modKey()}F</span>
          )}
        </label>
      </div>
      {(offline || syncError) && (
        <span title={offline ? t("Can't reach the server. Changes are paused.") : t("Sync problem: {syncError}", { syncError: syncError ?? "" })} className="hidden items-center gap-1 text-[12px] text-warn sm:flex">
          <CloudOff size={14} /> {offline ? t("Offline") : t("Sync problem")}
        </span>
      )}
      <span className="hidden sm:contents">
        <IconButton label={t("Password Generator")} onClick={() => ui.set({ generatorOpen: true })}>
          <KeyRound size={17} />
        </IconButton>
      </span>
      <Menu
        align="end"
        width={230}
        trigger={(
          <button className="hidden h-8 items-center gap-1 rounded-md px-2.5 text-[14px] text-link hover:bg-hover sm:flex">
            {t("Help")}
          </button>
        )}
        entries={[
          { label: t("Command Palette"), shortcut: `${modKey()}K`, onSelect: () => ui.set({ paletteOpen: true }) },
          { label: t("Keyboard Shortcuts"), shortcut: `${modKey()}/`, onSelect: () => ui.set({ shortcutsOpen: true }) },
          { label: t("Getting Started"), onSelect: () => ui.set({ startHereOpen: true }) },
          { label: t("Security Model"), onSelect: () => ui.set({ settings: "security" }) },
        ]}
      />
      <span className="contents sm:hidden">
        <IconButton label={t("Help")} onClick={() => ui.set({ shortcutsOpen: true })}>
          <HelpCircle size={18} />
        </IconButton>
      </span>
      <Hint
        label={
          <>
            {t("New Item")}{" "} <Kbd>{modKey()}N</Kbd>
          </>
        }
      >
        <button
          onClick={() => ui.openNewItem()}
          disabled={offline}
          title={offline ? t("You're offline. New items can be saved once OpenPassword reconnects.") : undefined}
          className="flex h-[30px] items-center gap-1.5 rounded-md bg-accent px-3 text-[14px] font-medium text-white hover:bg-accent-hover disabled:cursor-not-allowed disabled:opacity-50 disabled:hover:bg-accent"
        >
          <Plus size={17} strokeWidth={2.4} />
          <span className="hidden sm:inline">{t("New Item")}</span>
        </button>
      </Hint>
    </header>
  );
});
