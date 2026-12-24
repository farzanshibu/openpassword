"use client";
import { forwardRef, useMemo, useState } from "react";
import { HelpCircle, Menu as MenuIcon, PanelLeft, Plus, Search, X, KeyRound, CloudOff, CloudUpload } from "lucide-react";
import { Hint, IconButton, Kbd, cx, modKey } from "@/components/ui";
import { Menu } from "@/components/ui/menu";
import { CategoryIcon } from "@/components/icons/category-icon";
import { recentItems, useAccountPrefs } from "@/lib/account-prefs";
import { setPrefs, usePrefs } from "@/lib/prefs";
import { navigate } from "@/lib/router";
import { useVault } from "@/lib/vault";
import { ui, useUI } from "./ui-store";
import { itemSubtitle, primaryUrl, t, tn } from "@openpassword/core";

/** Under the empty search field: what was opened last on this device. */
function RecentlyOpened({ onDone }: { onDone: () => void }) {
  const uses = useAccountPrefs((p) => p.uses);
  const items = useVault((s) => s.items);
  const recent = useMemo(() => recentItems(uses, items), [uses, items]);
  if (!recent.length) return null;
  return (
    <div role="group" aria-label={t("Recently opened")} data-recents className="absolute inset-x-0 top-full z-40 mt-1.5 max-h-[min(70vh,440px)] overflow-y-auto rounded-xl bg-menu p-1.5 shadow-pop ring-1 ring-line">
      <div className="px-2.5 pb-1 pt-1.5 text-[11.5px] font-semibold uppercase tracking-wide text-fg3">{t("Recently opened")}</div>
      {recent.map((i) => (
        <button
          key={i.id}
          type="button"
          // the field keeps the focus until the click has happened
          onMouseDown={(e) => e.preventDefault()}
          onClick={() => {
            onDone();
            ui.set({ query: "", selection: [], editingId: null, mobilePane: "detail" });
            navigate({ view: { kind: "all" }, category: null, itemId: i.id });
          }}
          onKeyDown={(e) => {
            if (e.key !== "ArrowDown" && e.key !== "ArrowUp") return;
            e.preventDefault();
            const next = e.key === "ArrowDown" ? e.currentTarget.nextElementSibling : e.currentTarget.previousElementSibling;
            if (next instanceof HTMLButtonElement) next.focus();
          }}
          className="flex w-full items-center gap-2.5 rounded-lg px-2.5 py-1.5 text-left outline-none hover:bg-hover focus-visible:bg-hover"
        >
          <CategoryIcon category={i.category} size={24} url={primaryUrl(i)} title={i.title} />
          <span className="min-w-0 flex-1 truncate text-[13.5px] font-medium">{i.title || t("Untitled")}</span>
          <span className="max-w-[45%] truncate text-[12px] text-fg2">{itemSubtitle(i)}</span>
        </button>
      ))}
    </div>
  );
}

export const TopBar = forwardRef<HTMLInputElement>(function TopBar(_, searchRef) {
  const query = useUI((s) => s.query);
  const editing = useUI((s) => !!s.editingId);
  const [recents, setRecents] = useState(false);
  const me = useVault((s) => s.me)!;
  const account = useVault((s) => s.account)!;
  const syncError = useVault((s) => s.syncError);
  const offline = useVault((s) => s.offline);
  const offlineEdits = useVault((s) => s.offlineEdits);
  const waiting = useVault((s) => Object.keys(s.unsynced).length);
  const readOnly = offline && !offlineEdits;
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
        <div
          className="relative w-full max-w-[740px]"
          onFocus={(e) => e.target instanceof HTMLInputElement && setRecents(!query)}
          onBlur={(e) => !e.currentTarget.contains(e.relatedTarget) && setRecents(false)}
          onKeyDown={(e) => {
            if (!recents) return;
            if (e.key === "Escape") setRecents(false);
            const first = e.currentTarget.querySelector<HTMLElement>("[data-recents] button");
            if (e.key === "ArrowDown" && e.target instanceof HTMLInputElement && first) {
              e.preventDefault();
              e.stopPropagation();
              first.focus();
            }
          }}
        >
        <label className={cx("relative flex h-[30px] w-full items-center rounded-lg bg-input ring-1 ring-line-strong/60 focus-within:ring-2 focus-within:ring-accent")}>
          <Search size={16} className="pointer-events-none absolute left-2.5 text-fg2" />
          <input
            ref={searchRef}
            value={query}
            onMouseDown={() => setRecents(!query)}
            onChange={(e) => {
              setRecents(false);
              ui.set({ query: e.target.value, selection: [], mobilePane: "list" });
            }}
            onKeyDown={(e) => {
              if (e.key === "Escape") {
                ui.set({ query: "" });
                (e.target as HTMLInputElement).blur();
              }
              if (e.key === "ArrowDown" && !(recents && document.querySelector("[data-recents]"))) {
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
        {recents && !query && !editing && <RecentlyOpened onDone={() => setRecents(false)} />}
        </div>
      </div>
      {(offline || syncError) && (
        <span
          title={offline ? (readOnly ? t("Can't reach the server. Changes are paused.") : t("Can't reach the server. Changes are kept on this device and sync when it's back.")) : t("Sync problem: {syncError}", { syncError: syncError ?? "" })}
          className="hidden items-center gap-1 text-[12px] text-warn sm:flex"
        >
          <CloudOff size={14} /> {offline ? t("Offline") : t("Sync problem")}
          {waiting > 0 && <span className="text-fg2">· {tn("{count} waiting to sync", "{count} waiting to sync", waiting)}</span>}
        </span>
      )}
      {!offline && !syncError && waiting > 0 && (
        <span title={t("Changes made offline are being synced.")} className="hidden items-center gap-1 text-[12px] text-fg2 sm:flex">
          <CloudUpload size={14} /> {tn("{count} waiting to sync", "{count} waiting to sync", waiting)}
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
          disabled={readOnly}
          title={readOnly ? t("You're offline. New items can be saved once OpenPassword reconnects.") : undefined}
          className="flex h-[30px] items-center gap-1.5 rounded-md bg-accent px-3 text-[14px] font-medium text-white hover:bg-accent-hover disabled:cursor-not-allowed disabled:opacity-50 disabled:hover:bg-accent"
        >
          <Plus size={17} strokeWidth={2.4} />
          <span className="hidden sm:inline">{t("New Item")}</span>
        </button>
      </Hint>
    </header>
  );
});
