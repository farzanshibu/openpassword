"use client";
import { useMemo, useState } from "react";
import { create } from "zustand";
import { Check, ChevronsUpDown, Layers, Pencil, Plus, Trash2 } from "lucide-react";
import { collectionIncludes, emptyCollection, setCollectionVault, type Collection, type CollectionData, type VaultIcon as VaultIconId } from "@openpassword/core";
import { Button, Input, Label, Toggle, cx } from "@/components/ui";
import { Checkbox } from "@/components/ui/checkbox";
import { Menu, type MenuEntry } from "@/components/ui/menu";
import { Modal, confirmDialog } from "@/components/ui/modal";
import { toast, toastError } from "@/components/ui/toast";
import { VAULT_COLORS, VAULT_ICONS, VaultIcon } from "@/components/icons/vault-icon";
import { useVault } from "@/lib/vault";
import { deleteCollection, saveCollection, selectCollection, useCollections } from "@/lib/vault-model";
import { t } from "@openpassword/core";

/**
 * Collections: my own groupings of vaults, shown as a switcher at the top of the sidebar. They
 * filter what the app shows; they don't change who can open a vault. Stored end-to-end encrypted with my account
 * key and synced to my other devices.
 */

const useCollectionDialog = create<{ editing: { id: string | null } | null }>(() => ({ editing: null }));
export const openCollectionDialog = (id: string | null = null) => useCollectionDialog.setState({ editing: { id } });

/** The vault ids of the selected collection (null: no collection selected, everything shows). */
export function useCollectionVaultIds(): Set<string> | null {
  const selected = useCollections((s) => s.list.find((c) => c.id === s.selected) ?? null);
  const vaults = useVault((s) => s.vaults);
  return useMemo(() => (selected ? new Set(vaults.filter((v) => collectionIncludes(selected, v.id)).map((v) => v.id)) : null), [selected, vaults]);
}

export function CollectionSwitcher() {
  const list = useCollections((s) => s.list);
  const selectedId = useCollections((s) => s.selected);
  const vaultCount = useVault((s) => s.vaults.length);
  if (vaultCount < 2 && !list.length) return null;
  const selected = list.find((c) => c.id === selectedId) ?? null;
  const entries: MenuEntry[] = [
    { heading: t("Collections") },
    { label: t("All Vaults"), icon: <Layers size={14} />, checked: !selected, onSelect: () => selectCollection(null) },
    ...list.map((c) => ({
      label: c.name || t("Untitled"),
      icon: <VaultIcon icon={c.icon as VaultIconId} color={c.color} size={15} />,
      checked: c.id === selectedId,
      onSelect: () => selectCollection(c.id),
    })),
    "separator",
    { label: t("New Collection…"), icon: <Plus size={14} />, onSelect: () => openCollectionDialog(null) },
    ...(selected ? [{ label: t("Edit “{name}”…", { name: selected.name || t("Untitled") }), icon: <Pencil size={14} />, onSelect: () => openCollectionDialog(selected.id) }] : []),
  ];
  return (
    <>
      <Menu
        width={260}
        trigger={(
          <button
            type="button"
            aria-label={t("Choose a collection")}
            className="mt-2 flex h-9 w-full items-center gap-2 rounded-lg px-2.5 text-left text-[13.5px] ring-1 ring-line transition-colors hover:bg-hover aria-expanded:bg-hover"
          >
            {selected ? <VaultIcon icon={selected.icon as VaultIconId} color={selected.color} size={17} /> : <Layers size={16} className="text-fg2" />}
            <span className="min-w-0 flex-1 truncate font-medium">{selected ? selected.name || t("Untitled") : t("All Vaults")}</span>
            <ChevronsUpDown size={14} className="text-fg3" />
          </button>
        )}
        entries={entries}
      />
      <CollectionDialog />
    </>
  );
}

function CollectionDialog() {
  const editing = useCollectionDialog((s) => s.editing);
  const existing = useCollections((s) => (editing?.id ? s.list.find((c) => c.id === editing.id) : undefined));
  const vaults = useVault((s) => s.vaults);
  const [draft, setDraft] = useState<CollectionData>(emptyCollection());
  const [busy, setBusy] = useState(false);
  const key = editing ? (editing.id ?? "new") : null;
  const [lastKey, setLastKey] = useState<string | null>(null);
  if (key !== lastKey) {
    setLastKey(key);
    setDraft(existing ? { ...existing } : emptyCollection());
  }
  if (!editing) return null;
  const close = () => useCollectionDialog.setState({ editing: null });
  const save = async () => {
    if (!draft.name.trim()) return;
    setBusy(true);
    try {
      const saved = await saveCollection({ ...draft, name: draft.name.trim(), ...(existing ? { id: existing.id, version: existing.version } : {}) } as CollectionData & Partial<Collection>);
      if (!existing) selectCollection(saved.id);
      toast(existing ? t("Collection saved") : t("Created “{name}”", { name: saved.name }));
      close();
    } catch (e) {
      toastError(e);
    } finally {
      setBusy(false);
    }
  };
  const count = vaults.filter((v) => collectionIncludes(draft, v.id)).length;
  return (
    <Modal
      open
      onClose={close}
      title={existing ? t("Edit Collection") : t("New Collection")}
      width={480}
      footer={
        <>
          {existing && (
            <Button
              variant="ghost"
              className="mr-auto text-danger"
              icon={<Trash2 size={14} />}
              onClick={async () => {
                if (!(await confirmDialog({ title: t("Delete “{name}”?", { name: existing.name }), message: t("Only the collection is deleted. Its vaults and their items stay as they are."), confirmLabel: t("Delete Collection"), danger: true }))) return;
                try {
                  await deleteCollection(existing.id);
                  toast(t("Collection deleted"));
                  close();
                } catch (e) {
                  toastError(e);
                }
              }}
            >
              {t("Delete")}
            </Button>
          )}
          <Button onClick={close}>{t("Cancel")}</Button>
          <Button variant="primary" loading={busy} disabled={!draft.name.trim()} onClick={save}>
            {existing ? t("Save") : t("Create Collection")}
          </Button>
        </>
      }
    >
      <div className="space-y-4 p-5">
        <div className="flex items-center gap-4">
          <VaultIcon icon={draft.icon as VaultIconId} color={draft.color} size={48} />
          <div className="flex-1">
            <Label htmlFor="collection-name">{t("Name")}</Label>
            <Input id="collection-name" autoFocus value={draft.name} placeholder={t("Work, Family…")} maxLength={60} onChange={(e) => setDraft({ ...draft, name: e.target.value })} onKeyDown={(e) => e.key === "Enter" && save()} />
          </div>
        </div>
        <div>
          <Label>{t("Icon and color")}</Label>
          <div className="flex flex-wrap gap-1.5">
            {(Object.keys(VAULT_ICONS) as VaultIconId[]).slice(0, 12).map((ic) => {
              const I = VAULT_ICONS[ic];
              return (
                <button key={ic} type="button" aria-label={ic} onClick={() => setDraft({ ...draft, icon: ic })} className={cx("flex size-8 items-center justify-center rounded-lg ring-1", draft.icon === ic ? "bg-listsel ring-accent" : "ring-line hover:bg-hover")}>
                  <I size={15} />
                </button>
              );
            })}
          </div>
          <div className="mt-2 flex flex-wrap gap-2">
            {VAULT_COLORS.map((c) => (
              <button key={c} type="button" aria-label={c} onClick={() => setDraft({ ...draft, color: c })} className={cx("size-6 rounded-full ring-offset-2 ring-offset-[var(--bg-elev)]", draft.color === c && "ring-2 ring-accent")} style={{ background: c }} />
            ))}
          </div>
        </div>
        <div>
          <div className="mb-1.5 flex items-center justify-between">
            <Label className="mb-0">{t("Vaults ({count})", { count })}</Label>
          </div>
          <ul className="max-h-[240px] divide-y divide-line overflow-y-auto rounded-xl bg-card ring-1 ring-line">
            {vaults.map((v) => {
              const on = collectionIncludes(draft, v.id);
              const id = `col-vault-${v.id}`;
              return (
                <li key={v.id} className="flex items-center gap-3 px-3 py-2">
                  <Checkbox id={id} checked={on} onCheckedChange={(x) => setDraft(setCollectionVault(draft, v.id, !!x))} />
                  <label htmlFor={id} className="flex min-w-0 flex-1 items-center gap-2 text-[13.5px]">
                    <VaultIcon icon={v.icon} color={v.color} size={18} />
                    <span className="truncate">{v.name}</span>
                  </label>
                  {on && <Check size={13} className="text-fg3" />}
                </li>
              );
            })}
          </ul>
        </div>
        <div className="flex items-center justify-between gap-4 rounded-xl bg-card px-4 py-3 ring-1 ring-line">
          <div>
            <div className="text-[13.5px] font-medium">{t("Include new vaults")}</div>
            <div className="text-[12px] text-fg2">{t("Vaults you get access to later join this collection automatically.")}</div>
          </div>
          <Toggle
            checked={draft.includeNewVaults}
            label={t("Include new vaults")}
            onChange={(on) =>
              setDraft(
                on
                  ? { ...draft, includeNewVaults: true, excludedVaultIds: vaults.filter((v) => !collectionIncludes(draft, v.id)).map((v) => v.id) }
                  : { ...draft, includeNewVaults: false, vaultIds: vaults.filter((v) => collectionIncludes(draft, v.id)).map((v) => v.id), excludedVaultIds: [] },
              )
            }
          />
        </div>
        <p className="text-[12px] text-fg2">{t("Collections only change what this app shows. They're end-to-end encrypted and sync to your other devices; nobody else sees them.")}</p>
      </div>
    </Modal>
  );
}
