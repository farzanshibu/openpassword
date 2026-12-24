"use client";
import { useMemo, useState } from "react";
import { Search } from "lucide-react";
import { vaultCan, CATEGORY_MAP, PICKER_ORDER, newItem, type CategoryId, categoryName } from "@openpassword/core";
import { cx } from "@/components/ui";
import { Modal, confirmDialog } from "@/components/ui/modal";
import { CategoryIcon } from "@/components/icons/category-icon";
import { defaultVault } from "@/lib/account-prefs";
import { useVault } from "@/lib/vault";
import { getRoute } from "@/lib/router";
import { variableField } from "./environment";
import { ItemEditor } from "./item-editor";
import { ui, useUI } from "./ui-store";
import { t } from "@openpassword/core";

function CategoryPicker({ onPick }: { onPick: (c: CategoryId) => void }) {
  const [q, setQ] = useState("");
  const [showAll, setShowAll] = useState(true);
  const featured = PICKER_ORDER.filter((c) => CATEGORY_MAP[c].featured);
  const rest = PICKER_ORDER.filter((c) => !CATEGORY_MAP[c].featured);
  const matches = useMemo(() => PICKER_ORDER.filter((c) => [CATEGORY_MAP[c].name, categoryName(CATEGORY_MAP[c])].some((n) => n.toLowerCase().includes(q.toLowerCase()))), [q]);
  return (
    <div className="p-4">
      <label className="relative mb-4 flex items-center">
        <Search size={15} className="pointer-events-none absolute left-3 text-fg2" />
        <input
          autoFocus
          placeholder={t("Search categories")}
          value={q}
          onChange={(e) => setQ(e.target.value)}
          onKeyDown={(e) => e.key === "Enter" && matches[0] && onPick(matches[0])}
          className="h-9 w-full rounded-lg bg-input pl-9 pr-3 text-[14px] outline-none ring-1 ring-line focus:ring-2 focus:ring-accent"
        />
      </label>
      {q ? (
        <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
          {matches.map((c) => (
            <ListTile key={c} id={c} onPick={onPick} />
          ))}
          {!matches.length && <p className="col-span-2 py-8 text-center text-[13px] text-fg2">{t("No categories match “{q}”.", { q })}</p>}
        </div>
      ) : (
        <>
          <div className="grid grid-cols-2 gap-2.5 sm:grid-cols-3">
            {featured.map((c) => (
              <button
                key={c}
                onClick={() => onPick(c)}
                className="flex h-[92px] flex-col justify-between rounded-xl bg-input p-3 text-left ring-1 ring-line-strong/70 transition-colors hover:bg-hover hover:ring-line-strong focus-visible:ring-2 focus-visible:ring-accent"
              >
                <CategoryIcon category={c} size={30} />
                <span className="text-[14px] font-medium">{categoryName(CATEGORY_MAP[c])}</span>
              </button>
            ))}
          </div>
          {showAll && (
            <>
              <div className="my-4 h-px bg-line" />
              <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
                {rest.map((c) => (
                  <ListTile key={c} id={c} onPick={onPick} />
                ))}
              </div>
            </>
          )}
          <button className="mx-auto mt-4 block text-[13px] text-link hover:underline" onClick={() => setShowAll(!showAll)}>
            {showAll ? t("Show less") : t("Show more")}
          </button>
        </>
      )}
    </div>
  );
}

function ListTile({ id, onPick }: { id: CategoryId; onPick: (c: CategoryId) => void }) {
  return (
    <button
      onClick={() => onPick(id)}
      className={cx("flex h-[46px] items-center gap-3 rounded-lg bg-input px-3 text-left ring-1 ring-line-strong/70 transition-colors hover:bg-hover focus-visible:ring-2 focus-visible:ring-accent")}
    >
      <CategoryIcon category={id} size={28} />
      <span className="text-[14px]">{categoryName(CATEGORY_MAP[id])}</span>
    </button>
  );
}

export function NewItemModal() {
  const state = useUI((s) => s.newItem);
  const me = useVault((s) => s.me);
  const vaults = useVault((s) => s.vaults);
  const dirty = useUI((s) => s.dirty);
  const draft = useMemo(() => {
    if (!state.category || !me) return null;
    const route = getRoute();
    const routeVault = route.view.kind === "vault" ? route.view.id : undefined;
    const vaultId = [state.vaultId, routeVault, defaultVault()?.id].find((id) => id && vaults.some((v) => v.id === id && vaultCan(v, "create_items"))) ?? vaults[0]?.id;
    const item = newItem(state.category, vaultId!, me.id);
    if (route.view.kind === "tag") item.tags = [route.view.path];
    if (route.view.kind === "favorites") item.favorite = true;
    // an environment starts with a row to type the first variable into
    if (item.category === "ENVIRONMENT") item.sections[0].fields.push(variableField());
    return item;
    // a new draft each time the category changes
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [state.category, state.open]);

  const close = async () => {
    if (dirty && !(await confirmDialog({ title: t("Discard this item?"), message: t("The new item won't be saved."), confirmLabel: t("Discard"), danger: true }))) return;
    ui.closeNewItem();
  };
  const back = async () => {
    if (dirty && !(await confirmDialog({ title: t("Discard this item?"), message: t("Choosing another category starts over."), confirmLabel: t("Discard"), danger: true }))) return;
    ui.set({ newItem: { ...state, category: null }, dirty: false });
  };

  return (
    <Modal open={state.open} onClose={close} onBack={state.category ? back : undefined} title={state.category ? t("New {name}", { name: categoryName(CATEGORY_MAP[state.category]) }) : t("New Item")} width={state.category ? 640 : 600} className={state.category ? "h-[88vh]" : undefined}>
      {!state.category && <CategoryPicker onPick={(c) => ui.set({ newItem: { ...state, category: c } })} />}
      {state.category && draft && (
        <div className="h-full">
          <ItemEditor key={draft.id} item={draft} mode="new" onBack={back} />
        </div>
      )}
    </Modal>
  );
}
