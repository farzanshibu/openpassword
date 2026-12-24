"use client";
import { useMemo, useState } from "react";
import { useRouter } from "next/navigation";
import {
  Archive,
  ChevronDown,
  ChevronRight,
  LayoutGrid,
  Lock,
  LogOut,
  Plus,
  RotateCcw,
  Settings,
  ShieldCheck,
  Star,
  Tag as TagIcon,
  UserPlus,
  Users,
  KeyRound,
  Keyboard,
  Building2,
  Pencil,
  Trash2,
  Share2,
  Variable,
  RefreshCw,
  Plane,
  Layers,
  LayoutTemplate,
} from "lucide-react";
import { activeTemplates, buildTagTree, collectionIncludes, setCollectionVault, vaultCan, type TagNode, t, tn } from "@openpassword/core";
import { Avatar, IconButton, cx } from "@/components/ui";
import { Menu, openContextMenu } from "@/components/ui/menu";
import { confirmDialog, promptDialog } from "@/components/ui/modal";
import { toast, toastError } from "@/components/ui/toast";
import { VaultIcon } from "@/components/icons/vault-icon";
import { navigate, useRoute, sameView, type View } from "@/lib/router";
import { archiveItems, canOpenAdmin, chooseAccount, deleteTag, lock, moveItems, needsServer, renameTag, setFavorite, signOut, sync, trashItems, unsyncedCount, updateItems, useVault } from "@/lib/vault";
import { setPrefs, usePrefs } from "@/lib/prefs";
import { ui, useUI } from "./ui-store";
import { StartHereCard } from "./start-here";
import { CollectionSwitcher, useCollectionVaultIds } from "./collections";
import { saveCollection, useCollections } from "@/lib/vault-model";
import { travelVaultSummary, useTravelVaults } from "./travel-mode";

function Row({
  view,
  icon,
  label,
  count,
  depth = 0,
  onContextMenu,
  trailing,
}: {
  view: View;
  icon: React.ReactNode;
  label: string;
  count?: number;
  depth?: number;
  onContextMenu?: (e: React.MouseEvent) => void;
  trailing?: React.ReactNode;
}) {
  const route = useRoute();
  const query = useUI((s) => s.query);
  const active = !query && sameView(route.view, view);
  const showCounts = usePrefs((p) => p.showSidebarCounts);
  const [over, setOver] = useState(false);
  const droppable = view.kind === "vault" || view.kind === "favorites" || view.kind === "archive" || view.kind === "trash" || view.kind === "tag";
  return (
    <button
      onDragOver={(e) => {
        if (!droppable || !e.dataTransfer.types.includes("application/x-opw-items")) return;
        e.preventDefault();
        setOver(true);
      }}
      onDragLeave={() => setOver(false)}
      onDrop={(e) => {
        setOver(false);
        const raw = e.dataTransfer.getData("application/x-opw-items");
        if (!raw) return;
        e.preventDefault();
        dropItems(JSON.parse(raw) as string[], view);
      }}
      onClick={() => {
        ui.set({ query: "", selection: [], editingId: null, mobilePane: "list" });
        navigate({ view });
      }}
      onContextMenu={onContextMenu}
      onKeyDown={(e) => {
        if (onContextMenu && (e.key === "ContextMenu" || (e.shiftKey && e.key === "F10"))) onContextMenu(e as unknown as React.MouseEvent);
      }}
      aria-current={active ? "page" : undefined}
      style={{ paddingLeft: 10 + depth * 14 }}
      className={cx(
        "group flex h-9 w-full items-center gap-2.5 rounded-lg pr-2.5 text-left text-[14px] transition-colors duration-100",
        active ? "bg-sel font-semibold text-fg" : "text-fg hover:bg-hover",
        over && "bg-accent/25 ring-2 ring-accent",
      )}
    >
      <span className="flex w-5 shrink-0 justify-center">{icon}</span>
      <span className="min-w-0 flex-1 truncate">{label}</span>
      {trailing}
      {showCounts && count !== undefined && <span className="text-[12px] font-normal text-fg3">{count}</span>}
    </button>
  );
}

function dropItems(ids: string[], view: View) {
  const done = (msg: string) => () => toast(msg);
  const count = ids.length;
  if (view.kind === "vault") {
    const v = useVault.getState().vaults.find((x) => x.id === view.id);
    const name = v?.name ?? t("vault");
    moveItems(ids, view.id).then(done(tn("Moved item to {name}", "Moved {count} items to {name}", count, { name }))).catch(toastError);
  } else if (view.kind === "favorites") setFavorite(ids, true).then(done(tn("Added item to Favorites", "Added {count} items to Favorites", count))).catch(toastError);
  else if (view.kind === "archive") archiveItems(ids).then(done(tn("Archived item", "Archived {count} items", count))).catch(toastError);
  else if (view.kind === "trash") trashItems(ids).then(done(tn("Moved item to Recently Deleted", "Moved {count} items to Recently Deleted", count))).catch(toastError);
  else if (view.kind === "tag") {
    const tag = view.path;
    updateItems(ids, (i) => (i.tags.includes(tag) ? i : { ...i, tags: [...i.tags, tag] })).then(done(tn("Tagged item “{tag}”", "Tagged {count} items “{tag}”", count, { tag }))).catch(toastError);
  }
}

function SectionHeader({ id, title, onAdd, addLabel }: { id: string; title: string; onAdd?: () => void; addLabel?: string }) {
  const collapsed = usePrefs((p) => p.collapsed[id]);
  return (
    <div className="group mt-4 flex h-8 items-center gap-1.5 px-2.5 text-[12px] font-semibold uppercase tracking-wide text-fg2">
      <button
        className="flex flex-1 items-center gap-1.5 hover:text-fg"
        onClick={() => setPrefs((p) => ({ collapsed: { ...p.collapsed, [id]: !p.collapsed[id] } }))}
        aria-expanded={!collapsed}
      >
        {collapsed ? <ChevronRight size={14} /> : <ChevronDown size={14} />}
        {title}
      </button>
      {onAdd && (
        <IconButton label={addLabel ?? t("Add")} size={22} onClick={onAdd} tooltip="right">
          <Plus size={15} />
        </IconButton>
      )}
    </div>
  );
}

const TAG_COLORS = ["#3ccf7f", "#6aa1ff", "#f5b83d", "#ff6b61", "#ab9bff", "#2dd4bf", "#f472b6", "#fb923c"];
const tagColor = (path: string) => {
  let h = 0;
  for (const c of path) h = (h * 33 + c.charCodeAt(0)) >>> 0;
  return TAG_COLORS[h % TAG_COLORS.length];
};

function TagRows({ nodes, depth }: { nodes: TagNode[]; depth: number }) {
  const [open, setOpen] = useState<Record<string, boolean>>({});
  return (
    <>
      {nodes.map((n) => (
        <div key={n.path}>
          <Row
            view={{ kind: "tag", path: n.path }}
            depth={depth}
            label={n.name}
            count={n.count}
            icon={<TagIcon size={15} fill={tagColor(n.path)} color={tagColor(n.path)} />}
            trailing={
              n.children.length ? (
                <span
                  role="button"
                  aria-label={open[n.path] ? t("Collapse") : t("Expand")}
                  onClick={(e) => {
                    e.stopPropagation();
                    setOpen((o) => ({ ...o, [n.path]: !o[n.path] }));
                  }}
                  className="rounded p-0.5 text-fg3 hover:text-fg"
                >
                  {open[n.path] ? <ChevronDown size={13} /> : <ChevronRight size={13} />}
                </span>
              ) : null
            }
            onContextMenu={(e) =>
              openContextMenu(e, [
                {
                  label: t("Rename Tag…"),
                  icon: <Pencil size={14} />,
                  onSelect: async () => {
                    const to = await promptDialog({ title: t("Rename tag"), initial: n.path, confirmLabel: t("Rename"), message: t("Use / to nest tags, like Work/Clients.") });
                    if (to && to !== n.path) {
                      try {
                        await renameTag(n.path, to);
                        navigate({ view: { kind: "tag", path: to } });
                        toast(t("Tag renamed"));
                      } catch (err) {
                        toastError(err);
                      }
                    }
                  },
                },
                {
                  label: t("Delete Tag"),
                  icon: <Trash2 size={14} />,
                  danger: true,
                  onSelect: async () => {
                    if (await confirmDialog({ title: t("Delete the “{path}” tag?", { path: n.path }), message: tn("It will be removed from {count} item. The items won't be deleted.", "It will be removed from {count} items. The items won't be deleted.", n.count), confirmLabel: t("Delete Tag"), danger: true })) {
                      try {
                        await deleteTag(n.path);
                        navigate({ view: { kind: "all" } });
                      } catch (err) {
                        toastError(err);
                      }
                    }
                  },
                },
              ])
            }
          />
          {open[n.path] && n.children.length > 0 && <TagRows nodes={n.children} depth={depth + 1} />}
        </div>
      ))}
    </>
  );
}

export function AccountMenu() {
  const router = useRouter();
  const me = useVault((s) => s.me)!;
  const account = useVault((s) => s.account)!;
  const known = useVault((s) => s.known);
  const isAdmin = me.role === "owner" || me.role === "admin";
  const title = account.type === "individual" ? me.name : account.name;
  return (
    <Menu
      width={280}
      trigger={(
        <button className="flex h-12 w-full items-center gap-2.5 rounded-lg px-2 text-left transition-colors hover:bg-hover aria-expanded:bg-hover">
          <Avatar name={me.name} color={me.avatarColor} size={30} square />
          <span className="min-w-0 flex-1">
            <span className="block truncate text-[14.5px] font-semibold">{title}</span>
            {account.type !== "individual" && <span className="block truncate text-[11.5px] text-fg2">{me.name}</span>}
          </span>
          <ChevronDown size={16} className="text-fg2" />
        </button>
      )}
      entries={[
        { heading: me.email },
        { label: t("Settings"), icon: <Settings size={14} />, shortcut: "⌘,", onSelect: () => ui.set({ settings: "account" }) },
        ...(isAdmin
          ? [{ label: account.type === "individual" ? t("Manage account") : t("Admin console"), icon: <Building2 size={14} />, onSelect: () => { const why = canOpenAdmin(); if (why) toast(why); else router.push("/admin"); } }]
          : []),
        ...(account.type !== "individual" && isAdmin ? [{ label: t("Invite people"), icon: <UserPlus size={14} />, onSelect: () => router.push("/admin/invitations") }] : []),
        { label: t("Password Generator"), icon: <KeyRound size={14} />, onSelect: () => ui.set({ generatorOpen: true }) },
        { label: t("Keyboard Shortcuts"), icon: <Keyboard size={14} />, shortcut: "⌘/", onSelect: () => ui.set({ shortcutsOpen: true }) },
        { label: t("Sync Now"), icon: <RefreshCw size={14} />, onSelect: () => sync().then(() => toast(t("Up to date"))) },
        "separator",
        ...(known.length > 1
          ? [
              { heading: t("Switch account") },
              ...known
                .filter((k) => k.email !== me.email)
                .map((k) => ({ label: k.accountType === "individual" ? k.name : k.accountName, description: k.email, icon: <Users size={14} />, onSelect: () => chooseAccount(k.email) })),
              "separator" as const,
            ]
          : []),
        { label: t("Add Account…"), icon: <Plus size={14} />, onSelect: () => router.push("/signin?add=1") },
        { label: t("Lock"), icon: <Lock size={14} />, shortcut: "⌘⇧L", onSelect: () => lock() },
        {
          label: t("Sign Out"),
          icon: <LogOut size={14} />,
          onSelect: async () => {
            const waiting = unsyncedCount();
            const message = waiting
              ? tn("{count} change made offline hasn't synced yet: signing out deletes it from this device. This account will be removed from this device, and you'll need your Secret Key to sign in again.", "{count} changes made offline haven't synced yet: signing out deletes them from this device. This account will be removed from this device, and you'll need your Secret Key to sign in again.", waiting)
              : t("This account will be removed from this device. You'll need your Secret Key to sign in again.");
            if (await confirmDialog({ title: t("Sign out of this account?"), message, confirmLabel: t("Sign Out"), danger: true })) {
              await signOut();
              router.replace("/signin");
            }
          },
        },
      ]}
    />
  );
}

/** Banner while Travel Mode is on, with the vaults it keeps on this device. */
function TravelModeChip() {
  const on = useVault((s) => s.travelMode);
  const names = useTravelVaults();
  if (!on) return null;
  return (
    <button
      onClick={() => ui.set({ settings: "security" })}
      className="mt-2 flex w-full items-start gap-2 rounded-lg bg-warn/15 px-2.5 py-2 text-left text-warn ring-1 ring-warn/30"
    >
      <Plane size={15} className="mt-px shrink-0" />
      <span className="min-w-0">
        <span className="block text-[13px] font-medium">{t("Travel Mode is on")}</span>
        <span className="block text-[11.5px] opacity-90">{travelVaultSummary(names)}</span>
      </span>
    </button>
  );
}

export function Sidebar() {
  const allVaults = useVault((s) => s.vaults);
  const allItems = useVault((s) => s.items);
  const guest = useVault((s) => s.me?.role === "guest");
  const collections = useCollections((s) => s.list);
  // The selected collection limits the vaults (and their items) the app shows.
  const inCollection = useCollectionVaultIds();
  const vaults = useMemo(() => (inCollection ? allVaults.filter((v) => inCollection.has(v.id)) : allVaults), [allVaults, inCollection]);
  const items = useMemo(() => (inCollection ? Object.fromEntries(Object.entries(allItems).filter(([, i]) => inCollection.has(i.vaultId))) : allItems), [allItems, inCollection]);
  const prefs = usePrefs();
  const active = useMemo(() => Object.values(items).filter((i) => !i.trashedAt && !i.archivedAt && !i.template), [items]);
  const tags = useMemo(() => buildTagTree(active), [active]);
  const counts = useMemo(() => {
    const byVault: Record<string, number> = {};
    for (const i of active) byVault[i.vaultId] = (byVault[i.vaultId] ?? 0) + 1;
    return {
      all: active.length,
      fav: active.filter((i) => i.favorite).length,
      environments: active.filter((i) => i.category === "ENVIRONMENT").length,
      templates: activeTemplates(Object.values(items)).length,
      archive: Object.values(items).filter((i) => i.archivedAt && !i.trashedAt).length,
      trash: Object.values(items).filter((i) => i.trashedAt).length,
      byVault,
    };
  }, [active, items]);

  return (
    <nav aria-label={t("Sidebar")} className="flex h-full w-full flex-col bg-app">
      <div className="px-2.5 pt-2">
        <AccountMenu />
      </div>
      <div className="min-h-0 flex-1 overflow-y-auto px-2.5 pb-2">
        <TravelModeChip />
        <CollectionSwitcher />
        <StartHereCard />
        <div className="mt-2 space-y-px">
          <Row view={{ kind: "all" }} icon={<LayoutGrid size={17} className="text-fg2" />} label={t("All Items")} count={counts.all} />
          <Row view={{ kind: "favorites" }} icon={<Star size={17} fill="#f76b15" color="#f76b15" />} label={t("Favorites")} count={counts.fav} />
          <Row view={{ kind: "environments" }} icon={<Variable size={17} className="text-fg2" />} label={t("Environments")} count={counts.environments} />
          <Row view={{ kind: "watchtower" }} icon={<ShieldCheck size={17} className="text-fg2" />} label={t("Watchtower")} />
          {counts.templates > 0 && <Row view={{ kind: "templates" }} icon={<LayoutTemplate size={17} className="text-fg2" />} label={t("Templates")} count={counts.templates} />}
        </div>

        <SectionHeader id="vaults" title={t("Vaults")} onAdd={guest ? undefined : () => {
            const why = needsServer("vaults");
            if (why) toast(why, { icon: "info" });
            else ui.set({ vaultDialog: { mode: "create" } });
          }} addLabel={t("New Vault")} />
        {!prefs.collapsed.vaults && (
          <div className="space-y-px">
            {vaults.map((v) => (
              <Row
                key={v.id}
                view={{ kind: "vault", id: v.id }}
                icon={<VaultIcon icon={v.icon} color={v.color} size={19} />}
                label={v.name}
                count={counts.byVault[v.id] ?? 0}
                trailing={v.memberCount > 1 ? <Users size={13} className="text-fg3" /> : null}
                onContextMenu={(e) =>
                  openContextMenu(e, [
                    { label: t("New Item in Vault"), icon: <Plus size={14} />, onSelect: () => ui.openNewItem(null, v.id), disabled: !vaultCan(v, "create_items") },
                    v.type === "personal"
                      ? { label: t("Edit Vault…"), icon: <Pencil size={14} />, onSelect: () => ui.set({ vaultDialog: { mode: "edit", id: v.id } }), disabled: !vaultCan(v, "manage_vault") }
                      : {
                          label: vaultCan(v, "manage_vault") ? t("Vault Settings & People…") : t("Vault Details & Permissions…"),
                          icon: <Share2 size={14} />,
                          onSelect: () => ui.set({ vaultDialog: { mode: "edit", id: v.id } }),
                        },
                    ...(collections.length
                      ? [
                          "separator" as const,
                          {
                            label: t("Collections"),
                            icon: <Layers size={14} />,
                            submenu: collections.map((c) => ({
                              label: c.name || t("Untitled"),
                              checked: collectionIncludes(c, v.id),
                              onSelect: () => saveCollection(setCollectionVault(c, v.id, !collectionIncludes(c, v.id))).catch(toastError),
                            })),
                          },
                        ]
                      : []),
                  ])
                }
              />
            ))}
          </div>
        )}

        {tags.length > 0 && (
          <>
            <SectionHeader id="tags" title={t("Tags")} />
            {!prefs.collapsed.tags && (
              <div className="space-y-px">
                <TagRows nodes={tags} depth={0} />
              </div>
            )}
          </>
        )}
      </div>
      <div className="space-y-px border-t border-transparent px-2.5 pb-3 pt-2">
        <Row view={{ kind: "archive" }} icon={<Archive size={17} className="text-fg2" />} label={t("Archive")} count={counts.archive} />
        <Row view={{ kind: "trash" }} icon={<RotateCcw size={17} className="text-danger" />} label={t("Recently Deleted")} count={counts.trash} />
      </div>
    </nav>
  );
}
