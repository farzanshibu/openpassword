"use client";
import { useMemo, useState } from "react";
import { useRouter } from "next/navigation";
import { Archive, KeyRound, Keyboard, LayoutGrid, Lock, Moon, Plus, Settings, ShieldCheck, Star, Sun, Trash2, UserCog, Variable, LayoutTemplate, type LucideIcon } from "lucide-react";
import { CATEGORY_MAP, getUsername, itemSubtitle, matchesQuery, primaryUrl, type Item, categoryName } from "@openpassword/core";
import { Command, CommandDialog, CommandEmpty, CommandGroup, CommandInput, CommandItem, CommandList, CommandShortcut } from "@/components/ui/command";
import { modKey } from "@/components/ui";
import { CategoryIcon } from "@/components/icons/category-icon";
import { VaultIcon } from "@/components/icons/vault-icon";
import { recentItems, useAccountPrefs } from "@/lib/account-prefs";
import { setPrefs, usePrefs } from "@/lib/prefs";
import { navigate } from "@/lib/router";
import { canOpenAdmin, lock, useVault } from "@/lib/vault";
import { toast } from "@/components/ui/toast";
import { variableCount } from "./environment";
import { signInSearchText, signInSummary } from "./social-login";
import { ui, useUI } from "./ui-store";
import { t } from "@openpassword/core";
import { rich } from "@/lib/i18n-rich";

interface Action {
  id: string;
  label: string;
  icon: LucideIcon;
  shortcut?: string;
  keywords?: string[];
  run: () => void;
}

const MAX_ITEMS = 40;

function subtitle(item: Item, items: Record<string, Item>) {
  if (item.category === "ENVIRONMENT") return variableCount(item);
  if (item.category === "LOGIN" && !getUsername(item)) return signInSummary(item, items) ?? itemSubtitle(item);
  return itemSubtitle(item) || categoryName(CATEGORY_MAP[item.category]);
}

/** ⌘K: jump to any item, vault or view, or run an action. */
export function CommandPalette() {
  const open = useUI((s) => s.paletteOpen);
  const items = useVault((s) => s.items);
  const vaults = useVault((s) => s.vaults);
  const me = useVault((s) => s.me);
  const account = useVault((s) => s.account);
  const readOnly = useVault((s) => s.offline && !s.offlineEdits);
  const theme = usePrefs((p) => p.theme);
  const router = useRouter();
  const [query, setQuery] = useState("");
  const [wasOpen, setWasOpen] = useState(false);
  if (open !== wasOpen) {
    setWasOpen(open);
    if (open) setQuery("");
  }
  const close = () => ui.set({ paletteOpen: false });
  const run = (fn: () => void) => () => {
    close();
    // after the palette has closed, so a dialog it opens takes focus
    setTimeout(fn, 0);
  };

  const isAdmin = !!me && (me.role === "owner" || me.role === "admin") && account?.type !== "individual";
  const actions: Action[] = useMemo(() => {
    const dark = document.documentElement.dataset.theme === "dark";
    const list: Action[] = [
      { id: "new", label: t("New Item…"), icon: Plus, shortcut: `${modKey()}N`, keywords: ["create", "add"], run: () => ui.openNewItem() },
      { id: "new-login", label: t("New Login"), icon: Plus, keywords: ["create", "password", "website"], run: () => ui.openNewItem("LOGIN") },
      { id: "new-environment", label: t("New Environment"), icon: Plus, keywords: ["create", "env", "dotenv", "variables"], run: () => ui.openNewItem("ENVIRONMENT") },
      { id: "generator", label: t("Password Generator"), icon: KeyRound, shortcut: `${modKey()}G`, keywords: ["random", "generate"], run: () => ui.set({ generatorOpen: true }) },
      { id: "all", label: t("All Items"), icon: LayoutGrid, run: () => navigate({ view: { kind: "all" }, itemId: null, category: null }) },
      { id: "favorites", label: t("Favorites"), icon: Star, run: () => navigate({ view: { kind: "favorites" }, itemId: null, category: null }) },
      { id: "templates", label: t("Templates"), icon: LayoutTemplate, keywords: ["template", "new item", "preset"], run: () => navigate({ view: { kind: "templates" }, itemId: null, category: null }) },
      { id: "environments", label: t("Environments"), icon: Variable, keywords: ["env", "dotenv", "variables", "developer"], run: () => navigate({ view: { kind: "environments" }, itemId: null, category: null }) },
      { id: "watchtower", label: t("Watchtower"), icon: ShieldCheck, keywords: ["security", "weak", "reused", "breach"], run: () => navigate({ view: { kind: "watchtower" }, itemId: null, category: null }) },
      { id: "archive", label: t("Archive"), icon: Archive, run: () => navigate({ view: { kind: "archive" }, itemId: null, category: null }) },
      { id: "trash", label: t("Recently Deleted"), icon: Trash2, keywords: ["trash", "bin"], run: () => navigate({ view: { kind: "trash" }, itemId: null, category: null }) },
      { id: "settings", label: t("Settings"), icon: Settings, shortcut: `${modKey()},`, keywords: ["preferences"], run: () => ui.set({ settings: "account" }) },
      {
        id: "theme",
        label: dark ? t("Use Light Appearance") : t("Use Dark Appearance"),
        icon: dark ? Sun : Moon,
        keywords: ["theme", "dark", "light", "appearance"],
        run: () => setPrefs({ theme: dark ? "light" : "dark" }),
      },
      { id: "shortcuts", label: t("Keyboard Shortcuts"), icon: Keyboard, shortcut: `${modKey()}/`, run: () => ui.set({ shortcutsOpen: true }) },
      { id: "lock", label: t("Lock OpenPassword"), icon: Lock, shortcut: `⇧${modKey()}L`, run: () => lock() },
    ];
    if (isAdmin) list.push({ id: "admin", label: t("Admin Console"), icon: UserCog, keywords: ["manage", "people", "policies"], run: () => { const why = canOpenAdmin(); if (why) toast(why); else router.push("/admin"); } });
    return readOnly ? list.filter((a) => !a.id.startsWith("new")) : list;
    // theme is read from the document: re-run when the preference changes
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [isAdmin, readOnly, router, theme]);

  const q = query.trim().toLowerCase();
  const uses = useAccountPrefs((p) => p.uses);
  const recent = useMemo(() => (q ? [] : recentItems(uses, items)), [items, q, uses]);
  const found = useMemo(() => {
    const active = Object.values(items).filter((i) => !i.trashedAt && !i.archivedAt && !i.template);
    // nothing typed: what was opened last on this device, filled up with favorites and recent changes
    if (!q) return active.filter((i) => i.favorite).concat(active.filter((i) => !i.favorite).sort((a, b) => (b.lastUsedAt ?? b.updatedAt) - (a.lastUsedAt ?? a.updatedAt))).filter((i) => !recent.includes(i)).slice(0, Math.max(0, 8 - recent.length));
    return active
      .filter((i) => matchesQuery(i, q, (id) => vaults.find((v) => v.id === id)?.name) || getUsername(i).toLowerCase().includes(q) || primaryUrl(i).toLowerCase().includes(q) || signInSearchText(i).includes(q))
      .sort((a, b) => Number(!a.title.toLowerCase().startsWith(q)) - Number(!b.title.toLowerCase().startsWith(q)) || a.title.localeCompare(b.title))
      .slice(0, MAX_ITEMS);
  }, [items, q, recent, vaults]);
  const matchedActions = q ? actions.filter((a) => a.label.toLowerCase().includes(q) || a.keywords?.some((k) => k.includes(q))) : actions.slice(0, 7);
  const matchedVaults = q ? vaults.filter((v) => v.name.toLowerCase().includes(q)) : [];

  return (
    <CommandDialog open={open} onOpenChange={(o) => !o && close()} title={t("Search OpenPassword")} description={t("Search items, vaults and actions")}>
      <Command query={query} onQueryChange={setQuery} filter={false} autoHighlight loop>
        <CommandInput placeholder={t("Search items, vaults and actions")} />
        <CommandList>
          <CommandEmpty>{t("No results for “{query}”", { query: query.trim() })}</CommandEmpty>
          {[{ heading: t("Recently opened"), list: recent }, { heading: q ? t("Items") : t("Suggested"), list: found }].filter((g) => g.list.length).map((g) => (
            <CommandGroup key={g.heading} heading={g.heading}>
              {g.list.map((i) => (
                <CommandItem
                  key={i.id}
                  value={`item:${i.id}`}
                  label={i.title}
                  onSelect={run(() => {
                    ui.set({ query: "", selection: [], editingId: null, mobilePane: "detail" });
                    navigate({ view: { kind: "all" }, category: null, itemId: i.id });
                  })}
                >
                  <CategoryIcon category={i.category} size={26} url={primaryUrl(i)} title={i.title} />
                  <span className="min-w-0 flex-1">
                    <span className="block truncate font-medium">{i.title || t("Untitled")}</span>
                    <span className="block truncate text-[12px] text-fg2">{subtitle(i, items)}</span>
                  </span>
                  <span className="shrink-0 text-[11.5px] text-fg3">{vaults.length > 1 ? vaults.find((v) => v.id === i.vaultId)?.name : categoryName(CATEGORY_MAP[i.category])}</span>
                </CommandItem>
              ))}
            </CommandGroup>
          ))}
          {matchedVaults.length > 0 && (
            <CommandGroup heading={t("Vaults")}>
              {matchedVaults.map((v) => (
                <CommandItem key={v.id} value={`vault:${v.id}`} label={v.name} onSelect={run(() => navigate({ view: { kind: "vault", id: v.id }, itemId: null, category: null }))}>
                  <VaultIcon icon={v.icon} color={v.color} size={22} />
                  <span className="flex-1 truncate">{v.name}</span>
                </CommandItem>
              ))}
            </CommandGroup>
          )}
          {matchedActions.length > 0 && (
            <CommandGroup heading={t("Actions")}>
              {matchedActions.map((a) => (
                <CommandItem key={a.id} value={`action:${a.id}`} label={a.label} onSelect={run(a.run)}>
                  <span className="flex size-[26px] items-center justify-center rounded-md bg-card text-fg2 ring-1 ring-line group-data-[highlighted]/command-item:bg-white/15 group-data-[highlighted]/command-item:ring-white/20">
                    <a.icon className="size-[15px]" />
                  </span>
                  <span className="flex-1 truncate">{a.label}</span>
                  {a.shortcut && <CommandShortcut>{a.shortcut}</CommandShortcut>}
                </CommandItem>
              ))}
            </CommandGroup>
          )}
        </CommandList>
        <div className="flex shrink-0 items-center gap-4 border-t border-line bg-menu px-4 py-2 text-[11.5px] text-fg3" aria-hidden>
          <span>
            <kbd className="font-sans">↑↓</kbd> {" "}{t("to navigate")}
          </span>
          <span>
            <kbd className="font-sans">↵</kbd> {" "}{t("to open")}
          </span>
          <span>
            {rich(t("<kbd>esc</kbd> to close"), { kbd: (c) => <kbd className="font-sans">{c}</kbd> })}
          </span>
        </div>
      </Command>
    </CommandDialog>
  );
}
