"use client";
import { useMemo, useState } from "react";
import { ArrowLeftRight, ChevronRight, CornerDownLeft, Link2, Plus, Search, X } from "lucide-react";
import { addRelatedItem, getUsername, isRelatedField, relatedLinks, removeRelatedItem, type Field, type Item, type RelatedLink } from "@openpassword/core";
import { Button, IconButton, InfoTip, Input, cx } from "@/components/ui";
import { Modal } from "@/components/ui/modal";
import { toast, toastError } from "@/components/ui/toast";
import { CategoryIcon } from "@/components/icons/category-icon";
import { VaultIcon } from "@/components/icons/vault-icon";
import { navigate } from "@/lib/router";
import { canEdit, updateItems, useVault } from "@/lib/vault";
import { FieldShell } from "./field-view";
import { t } from "@openpassword/core";

/**
 * Related items: links between items, shown on both: an item lists the items it links to and the items that link
 * to it (including "Sign in with" links). Links are stored as reference fields in the linking item (see
 * @openpassword/core related.ts), so they're end-to-end encrypted with it.
 */

function directionLabel(l: RelatedLink): string {
  if (l.signIn) return t("Signs in with this item");
  if (l.direction === "from") return t("Links to this item");
  if (l.direction === "both") return t("Linked both ways");
  return "";
}

export function RelatedItemsCard({ item }: { item: Item }) {
  const items = useVault((s) => s.items);
  const vaults = useVault((s) => s.vaults);
  const editable = canEdit(item.vaultId) && !item.trashedAt;
  const links = useMemo(() => relatedLinks(item, items), [item, items]);
  const [picking, setPicking] = useState(false);
  if (!links.length && !editable) return null;
  const unlink = (id: string) => updateItems([item.id], (i) => removeRelatedItem(i, id)).then(() => toast(t("Link removed"))).catch(toastError);
  return (
    <section className="mt-4" aria-label={t("Related items")}>
      <div className="mb-1.5 flex items-center justify-between px-1">
        <h3 className="flex items-center gap-1.5 text-[12px] font-semibold uppercase tracking-wide text-fg2">
          {t("Related items")}
          <InfoTip>{t("Link items that belong together — a server and its database, a login and its recovery codes. Both items show the link.")}</InfoTip>
        </h3>
        {editable && (
          <button type="button" onClick={() => setPicking(true)} className="inline-flex items-center gap-1 rounded-md px-1.5 py-0.5 text-[12.5px] font-medium text-link hover:bg-hover">
            <Plus size={13} /> {" "}{t("Link Item")}
          </button>
        )}
      </div>
      {links.length === 0 ? (
        <p className="px-1 text-[12.5px] text-fg3">{t("Nothing linked yet.")}</p>
      ) : (
        <div className="divide-y divide-line overflow-hidden rounded-xl bg-card ring-1 ring-line">
          {links.map((l) => {
            const other = items[l.itemId];
            const vault = other ? vaults.find((v) => v.id === other.vaultId) : undefined;
            return (
              <div key={l.itemId} className="group flex items-center gap-3 px-3 py-2">
                {other ? (
                  <button
                    type="button"
                    onClick={() => navigate({ view: { kind: "all" }, itemId: other.id })}
                    className="flex min-w-0 flex-1 items-center gap-3 rounded-md text-left outline-none focus-visible:ring-2 focus-visible:ring-accent"
                  >
                    <CategoryIcon category={other.category} size={28} url={other.websites[0]?.url} title={other.title} />
                    <span className="min-w-0 flex-1">
                      <span className="block truncate text-[13.5px] font-medium">{other.title || t("Untitled")}</span>
                      <span className="flex items-center gap-1.5 truncate text-[12px] text-fg2">
                        {vault && <VaultIcon icon={vault.icon} color={vault.color} size={12} />}
                        {[getUsername(other), directionLabel(l)].filter(Boolean).join(" · ") || vault?.name}
                      </span>
                    </span>
                    {l.direction === "both" ? <ArrowLeftRight size={13} className="text-fg3" /> : l.direction === "from" ? <CornerDownLeft size={13} className="text-fg3" /> : null}
                    <ChevronRight size={14} className="text-fg3" />
                  </button>
                ) : (
                  <span className="flex flex-1 items-center gap-3 text-[13px] text-fg3">
                    <Link2 size={16} /> {" "}{t("Item not available (it's in a vault you can't open, or was deleted)")}
                  </span>
                )}
                {editable && l.direction !== "from" && (
                  <IconButton label={t("Remove link")} size={24} onClick={() => unlink(l.itemId)} className="text-fg3 opacity-60 hover:text-danger group-hover:opacity-100">
                    <X size={14} />
                  </IconButton>
                )}
              </div>
            );
          })}
        </div>
      )}
      {picking && <LinkItemPicker item={item} onClose={() => setPicking(false)} />}
    </section>
  );
}

function LinkItemPicker({ item, onClose }: { item: Item; onClose: () => void }) {
  const items = useVault((s) => s.items);
  const vaults = useVault((s) => s.vaults);
  const [q, setQ] = useState("");
  const [busy, setBusy] = useState<string | null>(null);
  const linked = useMemo(() => new Set(relatedLinks(item, items).filter((l) => l.direction !== "from").map((l) => l.itemId)), [item, items]);
  const candidates = useMemo(() => {
    const query = q.trim().toLowerCase();
    return Object.values(items)
      .filter((i) => i.id !== item.id && !i.trashedAt && !i.template && !linked.has(i.id))
      .filter((i) => !query || i.title.toLowerCase().includes(query) || getUsername(i).toLowerCase().includes(query))
      .sort((a, b) => a.title.localeCompare(b.title))
      .slice(0, 50);
  }, [items, item.id, linked, q]);
  const link = async (target: Item) => {
    setBusy(target.id);
    try {
      await updateItems([item.id], (i) => addRelatedItem(i, target.id));
      toast(t("Linked “{name}”", { name: target.title || t("Untitled") }));
      onClose();
    } catch (e) {
      toastError(e);
    } finally {
      setBusy(null);
    }
  };
  return (
    <Modal open onClose={onClose} title={t("Link a related item")} width={480}>
      <div className="border-b border-line p-3">
        <div className="relative">
          <Search size={14} className="pointer-events-none absolute left-2.5 top-1/2 -translate-y-1/2 text-fg3" />
          <Input autoFocus value={q} onChange={(e) => setQ(e.target.value)} placeholder={t("Search items")} className="pl-8" aria-label={t("Search items")} />
        </div>
        <p className="mt-2 text-[12px] text-fg2">{t("Both items will show the link. People who can't open the linked item's vault see “Item not available”.")}</p>
      </div>
      <div className="max-h-[50vh] overflow-y-auto p-2" role="listbox" aria-label={t("Items")}>
        {candidates.length === 0 && <p className="p-6 text-center text-[13px] text-fg2">{t("No items found.")}</p>}
        {candidates.map((c) => {
          const vault = vaults.find((v) => v.id === c.vaultId);
          return (
            <button
              key={c.id}
              type="button"
              role="option"
              aria-selected={false}
              disabled={!!busy}
              onClick={() => link(c)}
              className={cx("flex w-full items-center gap-3 rounded-lg px-2.5 py-2 text-left hover:bg-hover", busy === c.id && "opacity-60")}
            >
              <CategoryIcon category={c.category} size={28} url={c.websites[0]?.url} title={c.title} />
              <span className="min-w-0 flex-1">
                <span className="block truncate text-[13.5px] font-medium">{c.title || t("Untitled")}</span>
                <span className="flex items-center gap-1.5 truncate text-[12px] text-fg2">
                  {vault && <VaultIcon icon={vault.icon} color={vault.color} size={12} />}
                  {getUsername(c) || vault?.name}
                </span>
              </span>
            </button>
          );
        })}
      </div>
      <div className="flex justify-end border-t border-line p-3">
        <Button onClick={onClose}>{t("Cancel")}</Button>
      </div>
    </Modal>
  );
}

/** A related-item field where fields are listed one by one (history, editor). */
export function RelatedFieldView({ field }: { field: Field }) {
  const target = useVault((s) => (field.ref ? s.items[field.ref] : undefined));
  return (
    <FieldShell label={field.label || t("related item")}>
      {target ? (
        <button type="button" className="inline-flex items-center gap-2 text-link hover:underline" onClick={() => navigate({ view: { kind: "all" }, itemId: target.id })}>
          <CategoryIcon category={target.category} size={18} url={target.websites[0]?.url} title={target.title} />
          {target.title || t("Untitled")}
        </button>
      ) : (
        <span className="text-fg3">{t("Item not available")}</span>
      )}
    </FieldShell>
  );
}

/** Editor row content for a related-item field: read-only (remove it with the row's remove button). */
export function RelatedFieldInput({ field }: { field: Field }) {
  const target = useVault((s) => (field.ref ? s.items[field.ref] : undefined));
  return (
    <span className="flex items-center gap-2 py-1 text-[14px]">
      <Link2 size={14} className="text-fg3" />
      {target ? target.title || t("Untitled") : <span className="text-fg3">{t("Item not available")}</span>}
    </span>
  );
}

/** Sections without related-item fields (the Related items card shows them). */
export const withoutRelatedFields = <S extends { fields: Field[] }>(sections: S[]): S[] => sections.map((s) => ({ ...s, fields: s.fields.filter((f) => !isRelatedField(f)) }));
