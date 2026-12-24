"use client";
import { useEffect, useRef } from "react";
import {
  ArrowDownWideNarrow,
  Archive,
  Check,
  CloudUpload,
  Copy,
  ExternalLink,
  FolderInput,
  History,
  LayoutGrid,
  ListFilter,
  Pencil,
  RotateCcw,
  Share2,
  Star,
  Trash2,
  Link2,
  CopyPlus,
  ChevronDown,
  Plus,
  Search,
  Variable,
  LayoutTemplate,
  X,
} from "lucide-react";
import { CATEGORIES, CATEGORY_MAP, getOtpField, getPassword, getUsername, itemSubtitle, parseOtp, primaryUrl, totp, normalizeUrl, type Item, tn, categoryPlural, categoryName } from "@openpassword/core";
import { Button, IconButton, cx } from "@/components/ui";
import { Empty, EmptyContent, EmptyDescription, EmptyHeader, EmptyMedia, EmptyTitle } from "@/components/ui/empty";
import { Menu, openContextMenu, type MenuEntry } from "@/components/ui/menu";
import { confirmDialog, promptDialog } from "@/components/ui/modal";
import { toast, toastError } from "@/components/ui/toast";
import { CategoryIcon } from "@/components/icons/category-icon";
import { VaultIcon } from "@/components/icons/vault-icon";
import { navigate, useRoute } from "@/lib/router";
import { setPrefs, usePrefs, type ListSort } from "@/lib/prefs";
import { copyText } from "@/lib/clipboard";
import { archiveItems, deleteItemsPermanently, emptyTrash, moveItems, needsServer, restoreItems, saveItem, setFavorite, trashItems, useNeedsServer, useVault } from "@/lib/vault";
import { duplicateItem, makeTemplate, vaultCan } from "@openpassword/core";
import { can, canAll, canShareLinks, reportUsage } from "@/lib/vault-model";
import { ui, useUI } from "./ui-store";
import { useVisibleItems } from "./use-items";
import { WATCHTOWER_META } from "@openpassword/core";
import { signInSummary } from "./social-login";
import { copyDotenv, variableCount } from "./environment";
import { msg, t } from "@openpassword/core";
import { inSentence } from "@/lib/locale";

export function itemLink(item: Item) {
  return `${window.location.origin}/app#/AllItems?itemId=${item.id}`;
}

export async function confirmTrash(ids: string[]) {
  const items = useVault.getState().items;
  const first = items[ids[0]];
  if (!first) return;
  try {
    await trashItems(ids);
    toast(ids.length === 1 ? t("Moved “{name}” to Recently Deleted", { name: first.title || t("Untitled") }) : t("Moved {count} items to Recently Deleted", { count: ids.length }), {
      action: { label: t("Undo"), onClick: () => restoreItems(ids).catch(toastError) },
    });
  } catch (e) {
    toastError(e);
  }
}

export async function confirmDeleteForever(ids: string[]) {
  if (
    await confirmDialog({
      title: ids.length === 1 ? t("Delete this item permanently?") : t("Delete {count} items permanently?", { count: ids.length }),
      message: t("You can't undo this. Attachments and item history will be deleted too."),
      confirmLabel: t("Delete Permanently"),
      danger: true,
    })
  ) {
    try {
      await deleteItemsPermanently(ids);
      toast(t("Deleted permanently"));
    } catch (e) {
      toastError(e);
    }
  }
}

/** Keeps an item's layout (not what's in it) as a starting point for new items. */
async function saveAsTemplate(item: Item) {
  const title = (
    await promptDialog({
      title: t("Save as Template"),
      message: t("The template keeps the sections, field names, websites and tags. What you filled in isn't copied."),
      initial: item.title,
      confirmLabel: t("Save Template"),
    })
  )?.trim();
  if (!title) return;
  try {
    const saved = await saveItem(makeTemplate(item, title, useVault.getState().me?.id));
    toast(t("Saved “{title}”", { title }), { action: { label: t("Show"), onClick: () => navigate({ view: { kind: "templates" }, itemId: saved.id }) } });
  } catch (e) {
    toastError(e);
  }
}

export function itemMenu(item: Item, ids: string[] = [item.id]): MenuEntry[] {
  const vaults = useVault.getState().vaults;
  const all = ids.map((id) => useVault.getState().items[id]).filter(Boolean);
  const selected = all.length ? all : [item];
  // Vault permissions (server-enforced ones are refused by the server anyway; this keeps the menu honest).
  const editable = canAll(selected, "edit_items");
  const canDelete = canAll(selected, "delete_items");
  const canArchive = canAll(selected, "archive_items");
  const canCopyOut = canAll(selected, "copy_and_share_items");
  const passwords = can(item.vaultId, "view_and_copy_passwords");
  const multi = ids.length > 1;
  // offline: why something needs the server
  const noDelete = needsServer("deletePermanently");
  const noMove = needsServer("move");
  if (item.trashedAt) {
    return [
      { label: multi ? t("Restore {count} Items", { count: ids.length }) : t("Restore"), icon: <RotateCcw size={14} />, disabled: !canDelete, onSelect: () => restoreItems(ids).then(() => toast(t("Restored"))).catch(toastError) },
      { label: t("Delete Permanently"), icon: <Trash2 size={14} />, danger: true, disabled: !canDelete || !!noDelete, description: noDelete ?? undefined, onSelect: () => confirmDeleteForever(ids) },
    ];
  }
  const username = getUsername(item);
  const password = getPassword(item);
  const otp = getOtpField(item);
  const url = primaryUrl(item);
  const entries: MenuEntry[] = [];
  if (!multi && item.template) {
    entries.push({ label: t("New Item from Template"), icon: <Plus size={14} />, onSelect: () => ui.openFromTemplate(item) });
    if (editable) entries.push({ label: t("Edit"), icon: <Pencil size={14} />, shortcut: "⌘E", onSelect: () => (navigate({ itemId: item.id }), ui.set({ editingId: item.id })) });
    entries.push("separator");
  } else if (!multi) {
    if (username) entries.push({ label: t("Copy Username"), icon: <Copy size={14} />, shortcut: "⌘C", onSelect: () => copyText(username, t("Username copied")) });
    if (password && passwords) entries.push({ label: t("Copy Password"), icon: <Copy size={14} />, shortcut: "⌘⇧C", onSelect: () => (reportUsage(item, "copy", "password"), copyText(password, t("Password copied"), { sensitive: true })) });
    if (otp && passwords) {
      entries.push({
        label: t("Copy One-Time Password"),
        icon: <Copy size={14} />,
        shortcut: "⌘⌥C",
        onSelect: async () => {
          const p = parseOtp(otp.value);
          if (!p) return;
          reportUsage(item, "copy", "otp");
          copyText((await totp(p)).code, t("One-time password copied"), { sensitive: true });
        },
      });
    }
    if (item.category === "ENVIRONMENT" && passwords) entries.push({ label: t("Copy as .env"), icon: <Copy size={14} />, onSelect: () => void copyDotenv(item) });
    if (url) entries.push({ label: t("Open & Fill"), description: t("Opens the website in a new tab"), icon: <ExternalLink size={14} />, onSelect: () => window.open(normalizeUrl(url), "_blank", "noopener,noreferrer") });
    if (entries.length) entries.push("separator");
    if (editable && !item.archivedAt) entries.push({ label: t("Edit"), icon: <Pencil size={14} />, shortcut: "⌘E", onSelect: () => (navigate({ itemId: item.id }), ui.set({ editingId: item.id })) });
  }
  if (!item.template) entries.push({ label: item.favorite ? t("Remove from Favorites") : t("Add to Favorites"), icon: <Star size={14} />, disabled: !editable, onSelect: () => setFavorite(ids, !item.favorite).catch(toastError) });
  if (!multi && !item.template) {
    if (canShareLinks(item.vaultId)) entries.push({ label: t("Share…"), icon: <Share2 size={14} />, onSelect: () => ui.set({ shareItemId: item.id }) });
    if (item.shares?.length) entries.push({ label: t("Sharing History…"), icon: <History size={14} />, onSelect: () => ui.set({ shareHistoryId: item.id }) });
    entries.push({ label: t("Copy Private Link"), icon: <Link2 size={14} />, onSelect: () => copyText(itemLink(item), t("Link copied")) });
  }
  entries.push({
    label: t("Move or Copy"),
    icon: <FolderInput size={14} />,
    disabled: (!canDelete && !canCopyOut) || !!noMove,
    description: noMove ?? undefined,
    submenu: [
      ...vaults
        .filter((v) => vaultCan(v, "create_items") && canDelete)
        .map((v) => ({
          label: v.name,
          icon: <VaultIcon icon={v.icon} color={v.color} size={15} />,
          disabled: v.id === item.vaultId,
          onSelect: () =>
            moveItems(ids, v.id)
              .then(() => toast(t("Moved to {name}", { name: v.name })))
              .catch(toastError),
        })),
      "separator",
      { label: t("More options…"), onSelect: () => ui.set({ moveIds: ids }) },
    ],
  });
  if (!multi && can(item.vaultId, "create_items") && canCopyOut)
    entries.push({
      label: t("Duplicate"),
      icon: <CopyPlus size={14} />,
      onSelect: async () => {
        try {
          const copy = await saveItem(duplicateItem(item));
          navigate({ itemId: copy.id });
          ui.set({ editingId: copy.id });
        } catch (e) {
          toastError(e);
        }
      },
    });
  if (!multi && !item.template && can(item.vaultId, "create_items"))
    entries.push({ label: t("Save as Template…"), icon: <LayoutTemplate size={14} />, onSelect: () => void saveAsTemplate(item) });
  entries.push("separator");
  if (item.archivedAt) entries.push({ label: t("Restore from Archive"), icon: <RotateCcw size={14} />, disabled: !canArchive, onSelect: () => restoreItems(ids).then(() => toast(t("Restored"))).catch(toastError) });
  else if (!item.template) entries.push({ label: t("Archive"), icon: <Archive size={14} />, disabled: !canArchive, onSelect: () => archiveItems(ids).then(() => toast(multi ? t("Archived {count} items", { count: ids.length }) : t("Archived"), { action: { label: t("Undo"), onClick: () => restoreItems(ids) } })).catch(toastError) });
  entries.push({ label: t("Delete"), icon: <Trash2 size={14} />, shortcut: "⌫", danger: true, disabled: !canDelete, onSelect: () => confirmTrash(ids) });
  return entries;
}

function openRowMenu(e: React.MouseEvent | React.KeyboardEvent, item: Item) {
  const sel = useUI.getState().selection;
  const ids = sel.includes(item.id) ? sel : [item.id];
  if (!sel.includes(item.id)) {
    ui.set({ selection: [] });
    navigate({ itemId: item.id });
  }
  openContextMenu(e, itemMenu(item, ids));
}

/** The second line of a row: the username, or "Sign in with Google" for a login without one. */
function rowSubtitle(item: Item): string {
  if (item.category === "ENVIRONMENT") return variableCount(item);
  if (item.category === "LOGIN" && !getUsername(item)) {
    const social = signInSummary(item, useVault.getState().items);
    if (social) return social;
  }
  return itemSubtitle(item) || categoryName(CATEGORY_MAP[item.category]);
}

function Row({ item, selected, primary, tabbable, onClick }: { item: Item; selected: boolean; primary: boolean; tabbable: boolean; onClick: (e: React.MouseEvent) => void }) {
  const ref = useRef<HTMLButtonElement>(null);
  const vault = useVault((s) => s.vaults.find((v) => v.id === item.vaultId));
  const waiting = useVault((s) => !!s.unsynced[item.id]);
  const showVault = useRoute().view.kind !== "vault" && useVault.getState().vaults.length > 1;
  useEffect(() => {
    if (primary) ref.current?.scrollIntoView({ block: "nearest" });
  }, [primary]);
  return (
    <button
      ref={ref}
      data-item-row={item.id}
      onClick={onClick}
      role="option"
      aria-selected={selected}
      tabIndex={tabbable ? 0 : -1}
      onContextMenu={(e) => openRowMenu(e, item)}
      onKeyDown={(e) => {
        if (e.key === "ContextMenu" || (e.shiftKey && e.key === "F10")) openRowMenu(e, item);
      }}
      draggable
      onDragStart={(e) => {
        const sel = useUI.getState().selection;
        e.dataTransfer.setData("application/x-opw-items", JSON.stringify(sel.includes(item.id) ? sel : [item.id]));
      }}
      className={cx(
        "group flex h-[52px] w-full items-center gap-3 rounded-lg px-2.5 text-left outline-none transition-colors duration-75 focus-visible:ring-2 focus-visible:ring-accent focus-visible:ring-inset",
        selected ? "bg-listsel" : "hover:bg-hover",
      )}
    >
      <CategoryIcon category={item.category} size={32} url={primaryUrl(item)} title={item.title} />
      <span className="min-w-0 flex-1">
        <span className="flex items-center gap-1.5">
          <span className="truncate text-[14px] font-semibold">{item.title || t("Untitled")}</span>
          {item.favorite && <Star size={11} fill="#f76b15" color="#f76b15" className="shrink-0" />}
          {waiting && (
            <span title={t("Waiting to sync")} className="flex shrink-0 text-fg3">
              <CloudUpload size={12} aria-hidden />
              <span className="sr-only">{t("Waiting to sync")}</span>
            </span>
          )}
        </span>
        <span className="flex items-center gap-1.5 text-[12.5px] text-fg2">
          {showVault && vault && <VaultIcon icon={vault.icon} color={vault.color} size={12} />}
          <span className="truncate">{rowSubtitle(item)}</span>
        </span>
      </span>
    </button>
  );
}

const SORTS: { key: ListSort; label: string }[] = [
  { key: "title", label: msg("Title") },
  { key: "createdAt", label: msg("Date Created") },
  { key: "updatedAt", label: msg("Date Modified") },
  { key: "category", label: msg("Category") },
  // what was used on this device
  { key: "recent", label: msg("Recently Used") },
  { key: "frequent", label: msg("Frequently Used") },
];
const SORT_ORDERS = {
  text: [msg("Ascending (A–Z)"), msg("Descending (Z–A)")],
  date: [msg("Newest First"), msg("Oldest First")],
  frequent: [msg("Most Used First"), msg("Least Used First")],
};

function headerTitle(view: ReturnType<typeof useRoute>["view"], query: string): string | null {
  if (query) return t("Search Results");
  if (view.kind === "archive") return t("Archive");
  if (view.kind === "trash") return t("Recently Deleted");
  if (view.kind === "environments") return t("Environments");
  if (view.kind === "templates") return t("Templates");
  if (view.kind === "watchtower" && view.issue) return t(WATCHTOWER_META[view.issue].title);
  return null;
}

export function ItemList() {
  const route = useRoute();
  const noDelete = useNeedsServer("deletePermanently");
  const query = useUI((s) => s.query);
  const selection = useUI((s) => s.selection);
  const { items, groups, inView } = useVisibleItems();
  const prefs = usePrefs();
  const listRef = useRef<HTMLDivElement>(null);
  const lastClicked = useRef<string | null>(null);

  const select = (item: Item, e: React.MouseEvent) => {
    const { editingId, dirty } = useUI.getState();
    if (editingId && dirty && editingId !== item.id) {
      toast(t("Save or cancel your changes first"), { icon: "info" });
      return;
    }
    if (e.metaKey || e.ctrlKey) {
      const base = selection.length ? selection : route.itemId ? [route.itemId] : [];
      const next = base.includes(item.id) ? base.filter((x) => x !== item.id) : [...base, item.id];
      ui.set({ selection: next.length > 1 ? next : [], editingId: null });
      if (next.length === 1) navigate({ itemId: next[0] });
    } else if (e.shiftKey && (lastClicked.current || route.itemId)) {
      const anchor = items.findIndex((i) => i.id === (lastClicked.current ?? route.itemId));
      const idx = items.findIndex((i) => i.id === item.id);
      const [a, b] = anchor < idx ? [anchor, idx] : [idx, anchor];
      ui.set({ selection: items.slice(a, b + 1).map((i) => i.id), editingId: null });
      return;
    } else {
      ui.set({ selection: [], editingId: null, mobilePane: "detail" });
      navigate({ itemId: item.id });
    }
    lastClicked.current = item.id;
  };

  const onKeyDown = (e: React.KeyboardEvent) => {
    if (e.key !== "ArrowDown" && e.key !== "ArrowUp") return;
    e.preventDefault();
    const idx = items.findIndex((i) => i.id === route.itemId);
    const next = items[Math.max(0, Math.min(items.length - 1, idx + (e.key === "ArrowDown" ? 1 : -1)))];
    if (next) {
      navigate({ itemId: next.id }, { replace: true });
      ui.set({ selection: [], editingId: null });
      requestAnimationFrame(() => listRef.current?.querySelector<HTMLElement>(`[data-item-row="${next.id}"]`)?.focus());
    }
  };

  const title = headerTitle(route.view, query);
  const cats = CATEGORIES.filter((c) => inView.some((i) => i.category === c.id));
  const catLabel = route.category ? categoryPlural(CATEGORY_MAP[route.category]) : t("All Categories");

  return (
    <section aria-label={t("Items")} className="flex h-full min-w-0 flex-col bg-pane">
      <div className="flex h-[46px] shrink-0 items-center gap-1 px-3">
        {title ? (
          <div className="flex-1 truncate text-[14px] font-semibold">{title}</div>
        ) : (
          <div className="flex-1">
            <Menu
              width={240}
              trigger={(
                <button className="flex h-8 items-center gap-1.5 rounded-md px-1.5 text-[14px] font-medium hover:bg-hover">
                  {route.category ? <CategoryIcon category={route.category} size={18} /> : <LayoutGrid size={16} className="text-[#6aa1ff]" fill="#6aa1ff" />}
                  {catLabel}
                  <ChevronDown size={15} className="text-fg2" />
                </button>
              )}
              entries={() => [
                { label: t("All Categories"), icon: <LayoutGrid size={14} />, checked: !route.category, onSelect: () => navigate({ category: null }) },
                "separator",
                ...cats.map((c) => ({
                  label: categoryPlural(c),
                  icon: <CategoryIcon category={c.id} size={16} />,
                  checked: route.category === c.id,
                  onSelect: () => navigate({ category: c.id, itemId: null }),
                })),
              ]}
            />
          </div>
        )}
        {route.view.kind === "trash" && inView.length > 0 && (
          <button
            disabled={!!noDelete}
            title={noDelete ?? undefined}
            className="mr-1 rounded-md px-2 py-1 text-[13px] font-medium text-danger hover:bg-hover disabled:cursor-not-allowed disabled:opacity-50 disabled:hover:bg-transparent"
            onClick={async () => {
              if (await confirmDialog({ title: t("Empty Recently Deleted?"), message: tn("{count} item will be permanently deleted. You can't undo this.", "{count} items will be permanently deleted. You can't undo this.", inView.length), confirmLabel: t("Empty"), danger: true }))
                emptyTrash().then(() => toast(t("Recently Deleted emptied"))).catch(toastError);
            }}
          >
            {t("Empty")}
          </button>
        )}
        <Menu
          align="end"
          width={220}
          trigger={(
            <IconButton label={t("Sort")} size={30}>
              <ArrowDownWideNarrow size={17} />
            </IconButton>
          )}
          entries={() => [
            { heading: t("Sort by") },
            ...SORTS.map((s) => ({ label: t(s.label), checked: prefs.sortKey === s.key, onSelect: () => setPrefs({ sortKey: s.key, sortDir: s.key === "title" || s.key === "category" ? "asc" : "desc" }) })),
            "separator",
            ...(["first", "second"] as const).map((which, n) => {
              const text = prefs.sortKey === "title" || prefs.sortKey === "category";
              const sortDir = text === (which === "first") ? ("asc" as const) : ("desc" as const);
              return { label: t(SORT_ORDERS[text ? "text" : prefs.sortKey === "frequent" ? "frequent" : "date"][n]), checked: prefs.sortDir === sortDir, onSelect: () => setPrefs({ sortDir }) };
            }),
          ]}
        />
      </div>
      <div className="shrink-0 px-3 pb-2">
        <label className="relative flex h-8 w-full items-center rounded-lg bg-input ring-1 ring-line-strong/60 focus-within:ring-2 focus-within:ring-accent">
          <Search size={15} className="pointer-events-none absolute left-2.5 text-fg2" />
          <input
            type="search"
            value={query}
            onChange={(e) => ui.set({ query: e.target.value, selection: [] })}
            onKeyDown={(e) => {
              if (e.key === "Escape") {
                ui.set({ query: "" });
                (e.target as HTMLInputElement).blur();
              }
              if (e.key === "ArrowDown") {
                e.preventDefault();
                listRef.current?.querySelector<HTMLElement>("[data-item-row]")?.focus();
              }
            }}
            placeholder={t("Quick search")}
            aria-label={t("Search this list")}
            autoComplete="off"
            className="h-full w-full bg-transparent pl-8 pr-8 text-[13.5px] outline-none placeholder:text-fg2 [&::-webkit-search-cancel-button]:hidden"
          />
          {query && (
            <button aria-label={t("Clear search")} onClick={() => ui.set({ query: "" })} className="absolute right-2 rounded-full p-0.5 text-fg2 hover:text-fg">
              <X size={14} />
            </button>
          )}
        </label>
      </div>
      <div ref={listRef} className="min-h-0 flex-1 overflow-y-auto px-2 pb-4" onKeyDown={onKeyDown} role="listbox" aria-label={title ?? catLabel} aria-multiselectable>
        {groups.map((g) => (
          <div key={g.label} role="group" aria-label={g.label}>
            <div className="sticky top-0 z-[1] bg-pane px-2.5 pb-1.5 pt-3 text-[12px] font-semibold uppercase tracking-wide text-fg2">{g.label}</div>
            {g.items.map((i) => (
              <Row
                key={i.id}
                item={i}
                tabbable={route.itemId ? route.itemId === i.id : i.id === items[0]?.id}
                primary={route.itemId === i.id}
                selected={selection.length ? selection.includes(i.id) : route.itemId === i.id}
                onClick={(e) => select(i, e)}
              />
            ))}
          </div>
        ))}
        {items.length > 0 ? (
          <div className="py-4 text-center text-[13px] text-fg2">
            {tn("{count} Item", "{count} Items", items.length)}
            {selection.length > 1 && (
              <span className="ml-1 inline-flex items-center gap-1 text-link">
                · <Check size={12} /> {tn("{count} selected", "{count} selected", selection.length)}
              </span>
            )}
          </div>
        ) : (
          <EmptyList />
        )}
      </div>
    </section>
  );
}

function EmptyList() {
  const route = useRoute();
  const query = useUI((s) => s.query);
  let title = t("No items");
  let text = "";
  let icon = <LayoutGrid />;
  if (query) {
    title = t("No results");
    text = t("Nothing matches “{query}”. Try another word, or search all vaults from the top bar.", { query });
    icon = <ListFilter />;
  } else if (route.category) {
    title = t("No {category}", { category: inSentence(categoryPlural(CATEGORY_MAP[route.category])) });
    text = t("There's nothing in this category here yet.");
  } else if (route.view.kind === "environments") {
    title = t("No environments yet");
    text = t("Keep the variables your programs need here, import them from a .env file, and share them through a vault.");
    icon = <Variable />;
  } else if (route.view.kind === "templates") {
    title = t("No templates yet");
    text = t("Start new items from a layout you made. Create one here, or choose Save as Template in an item's menu.");
    icon = <LayoutTemplate />;
  } else if (route.view.kind === "favorites") {
    title = t("No favorites yet");
    text = t("Items you mark as favorites will show up here.");
    icon = <Star />;
  } else if (route.view.kind === "archive") {
    title = t("Archive is empty");
    text = t("Items you archive are hidden from search and All Items, but you can restore them anytime.");
    icon = <Archive />;
  } else if (route.view.kind === "trash") {
    title = t("Nothing in Recently Deleted");
    text = t("Items you delete stay here for 30 days before being permanently deleted.");
    icon = <Trash2 />;
  } else if (route.view.kind === "watchtower") {
    title = t("All clear");
    text = t("Nothing needs your attention here.");
    icon = <Check />;
  } else {
    text = t("Save logins, cards, notes and more. Everything is encrypted on this device before it's stored.");
  }
  return (
    <Empty className="px-6 pt-14">
      <EmptyHeader>
        <EmptyMedia variant="icon">{icon}</EmptyMedia>
        <EmptyTitle>{title}</EmptyTitle>
        <EmptyDescription className="max-w-[240px]">{text}</EmptyDescription>
      </EmptyHeader>
      {!query && route.view.kind === "environments" && (
        <EmptyContent>
          <Button size="sm" variant="primary" icon={<Plus size={14} />} onClick={() => ui.openNewItem("ENVIRONMENT")}>
            {t("New Environment")}
          </Button>
        </EmptyContent>
      )}
      {!query && route.view.kind === "templates" && (
        <EmptyContent>
          <Button size="sm" variant="primary" icon={<Plus size={14} />} onClick={() => ui.openNewItem()}>
            {t("New Template")}
          </Button>
        </EmptyContent>
      )}
      {!query && (route.view.kind === "all" || route.view.kind === "vault") && (
        <EmptyContent>
          <Button size="sm" variant="primary" icon={<Plus size={14} />} onClick={() => ui.openNewItem(null, route.view.kind === "vault" ? route.view.id : undefined)}>
            {t("Create a new item")}
          </Button>
        </EmptyContent>
      )}
    </Empty>
  );
}
