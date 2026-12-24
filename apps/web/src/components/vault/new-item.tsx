"use client";
import { useMemo, useState } from "react";
import { ChevronRight, LayoutTemplate, Search } from "lucide-react";
import { vaultCan, CATEGORY_MAP, PICKER_ORDER, activeTemplates, itemFromTemplate, newItem, type CategoryId, type Item, categoryName } from "@openpassword/core";
import { cx } from "@/components/ui";
import { Modal, confirmDialog } from "@/components/ui/modal";
import { CategoryIcon } from "@/components/icons/category-icon";
import { VaultIcon } from "@/components/icons/vault-icon";
import { defaultVault } from "@/lib/account-prefs";
import { useVault } from "@/lib/vault";
import { getRoute, navigate, useRoute } from "@/lib/router";
import { variableField } from "./environment";
import { ItemEditor } from "./item-editor";
import { ui, useUI } from "./ui-store";
import { t } from "@openpassword/core";

function CategoryPicker({ onPick, templates, onPickTemplate, onManage }: { onPick: (c: CategoryId) => void; templates: Item[]; onPickTemplate: (t: Item) => void; onManage?: () => void }) {
  const [q, setQ] = useState("");
  const [showAll, setShowAll] = useState(true);
  const featured = PICKER_ORDER.filter((c) => CATEGORY_MAP[c].featured);
  const rest = PICKER_ORDER.filter((c) => !CATEGORY_MAP[c].featured);
  const matches = useMemo(() => PICKER_ORDER.filter((c) => [CATEGORY_MAP[c].name, categoryName(CATEGORY_MAP[c])].some((n) => n.toLowerCase().includes(q.toLowerCase()))), [q]);
  const found = templates.filter((i) => i.title.toLowerCase().includes(q.trim().toLowerCase()));
  return (
    <div className="p-4">
      <label className="relative mb-4 flex items-center">
        <Search size={15} className="pointer-events-none absolute left-3 text-fg2" />
        <input
          autoFocus
          placeholder={t("Search categories")}
          value={q}
          onChange={(e) => setQ(e.target.value)}
          onKeyDown={(e) => {
            if (e.key !== "Enter" || !q.trim()) return;
            if (found[0]) onPickTemplate(found[0]);
            else if (matches[0]) onPick(matches[0]);
          }}
          className="h-9 w-full rounded-lg bg-input pl-9 pr-3 text-[14px] outline-none ring-1 ring-line focus:ring-2 focus:ring-accent"
        />
      </label>
      {q ? (
        <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
          {found.map((i) => (
            <TemplateTile key={i.id} template={i} onPick={onPickTemplate} />
          ))}
          {matches.map((c) => (
            <ListTile key={c} id={c} onPick={onPick} />
          ))}
          {!matches.length && !found.length && <p className="col-span-2 py-8 text-center text-[13px] text-fg2">{t("No categories match “{q}”.", { q })}</p>}
        </div>
      ) : (
        <>
          {templates.length > 0 && (
            <section aria-label={t("Templates")} className="mb-4">
              <h3 className="mb-2 text-[12px] font-semibold uppercase tracking-wide text-fg2">{t("Templates")}</h3>
              <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
                {templates.map((i) => (
                  <TemplateTile key={i.id} template={i} onPick={onPickTemplate} />
                ))}
              </div>
              <div className="mt-4 h-px bg-line" />
            </section>
          )}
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
          <div className="mt-4 flex justify-center gap-5 text-[13px] text-link">
            <button className="hover:underline" onClick={() => setShowAll(!showAll)}>
              {showAll ? t("Show less") : t("Show more")}
            </button>
            {onManage && (
              <button className="inline-flex items-center gap-1 hover:underline" onClick={onManage}>
                <LayoutTemplate size={13} /> {t("Manage Templates")}
              </button>
            )}
          </div>
        </>
      )}
    </div>
  );
}

function TemplateTile({ template, onPick }: { template: Item; onPick: (t: Item) => void }) {
  const vault = useVault((s) => (s.vaults.length > 1 ? s.vaults.find((v) => v.id === template.vaultId) : undefined));
  return (
    <button
      data-template={template.id}
      onClick={() => onPick(template)}
      className="flex h-[46px] min-w-0 items-center gap-3 rounded-lg bg-input px-3 text-left ring-1 ring-line-strong/70 transition-colors hover:bg-hover focus-visible:ring-2 focus-visible:ring-accent"
    >
      <CategoryIcon category={template.category} size={28} />
      <span className="min-w-0 flex-1 truncate text-[14px]">{template.title || t("Untitled")}</span>
      {vault ? (
        <span title={vault.name} className="flex shrink-0">
          <VaultIcon icon={vault.icon} color={vault.color} size={15} />
        </span>
      ) : (
        <ChevronRight size={14} className="shrink-0 text-fg3" />
      )}
    </button>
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
  const items = useVault((s) => s.items);
  // in the Templates list, "New Item" makes a template
  const making = useRoute().view.kind === "templates" && !state.templateId;
  const templates = useMemo(() => (state.open && !making ? activeTemplates(Object.values(items)) : []), [items, making, state.open]);
  const draft = useMemo(() => {
    if (!state.category || !me) return null;
    if (state.draft?.category === state.category) return state.draft;
    const route = getRoute();
    const routeVault = route.view.kind === "vault" ? route.view.id : undefined;
    const template = state.templateId ? useVault.getState().items[state.templateId] : undefined;
    const vaultId = [state.vaultId, routeVault, template?.vaultId, defaultVault()?.id].find((id) => id && vaults.some((v) => v.id === id && vaultCan(v, "create_items"))) ?? vaults[0]?.id;
    if (template) {
      const item = itemFromTemplate(template, vaultId!, me.id);
      if (route.view.kind === "tag" && !item.tags.includes(route.view.path)) item.tags.push(route.view.path);
      if (route.view.kind === "favorites") item.favorite = true;
      return item;
    }
    const item = newItem(state.category, vaultId!, me.id);
    if (route.view.kind === "templates") item.template = true;
    if (route.view.kind === "tag") item.tags = [route.view.path];
    if (route.view.kind === "favorites") item.favorite = true;
    // an environment starts with a row to type the first variable into
    if (item.category === "ENVIRONMENT") item.sections[0].fields.push(variableField());
    return item;
    // a new draft each time the category changes
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [state.category, state.templateId, state.open]);

  const close = async () => {
    if (dirty && !(await confirmDialog({ title: t("Discard this item?"), message: t("The new item won't be saved."), confirmLabel: t("Discard"), danger: true }))) return;
    ui.closeNewItem();
  };
  const back = async () => {
    if (dirty && !(await confirmDialog({ title: t("Discard this item?"), message: t("Choosing another category starts over."), confirmLabel: t("Discard"), danger: true }))) return;
    ui.set({ newItem: { ...state, category: null, templateId: undefined }, dirty: false });
  };

  return (
    <Modal open={state.open} onClose={close} onBack={state.category ? back : undefined} title={making ? t("New Template") : state.category ? t("New {name}", { name: categoryName(CATEGORY_MAP[state.category]) }) : t("New Item")} width={state.category ? 640 : 600} className={state.category ? "h-[88vh]" : undefined}>
      {!state.category && (
        <CategoryPicker
          onPick={(c) => ui.set({ newItem: { ...state, category: c } })}
          templates={templates}
          onPickTemplate={(i) => ui.set({ newItem: { ...state, category: i.category, templateId: i.id } })}
          onManage={
            making
              ? undefined
              : () => {
                  ui.closeNewItem();
                  ui.set({ query: "", selection: [], mobilePane: "list" });
                  navigate({ view: { kind: "templates" } });
                }
          }
        />
      )}
      {state.category && draft && (
        <div className="h-full">
          <ItemEditor key={draft.id} item={draft} mode="new" onBack={back} />
        </div>
      )}
    </Modal>
  );
}
