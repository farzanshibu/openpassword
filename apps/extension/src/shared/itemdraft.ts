/**
 * Creating and editing items in the popup: what an unsaved draft is, and how it becomes the item that's saved. The
 * popup never has an item's whole contents (popupItem leaves out history, passkey private keys and, in vaults without
 * "View and copy passwords", every concealed value), so the background puts a draft on top of the stored item.
 * Free of extension APIs, so it's unit-tested (itemdraft.test.ts).
 */
import {
  CATEGORY_MAP,
  PICKER_ORDER,
  hostname,
  isEnvName,
  itemFromTemplate,
  normalizeUrl,
  vaultCan,
  type CategoryId,
  type Field,
  type Item,
  type Section,
  type Vault,
} from "@openpassword/core";
import { HIDDEN_VALUE } from "./messages.ts";

export interface ItemDraft {
  mode: "new" | "edit";
  /** as the popup has it; a new item already has its id, so saving it twice can't make two */
  item: Item;
  /** what editing started from, to tell whether anything changed */
  initial: Item;
  /** the vault to save it in (moves an existing item) */
  vaultId: string;
  /** the account it belongs to, when more than one is signed in */
  accountId?: string;
}

/** The parts of an item the editor changes; everything else stays as stored. */
const EDITED = ["title", "sections", "websites", "notes", "tags", "favorite"] as const;

export const isDirty = (d: ItemDraft): boolean => d.vaultId !== d.initial.vaultId || EDITED.some((k) => JSON.stringify(d.item[k]) !== JSON.stringify(d.initial[k]));

/** A new item's draft from a template. What the popup only has a placeholder for (a view-only vault) starts empty. */
export function templateDraft(template: Item, vault: { id: string; accountId?: string }): ItemDraft {
  const item = itemFromTemplate(template, vault.id);
  item.sections = item.sections.map((s) => ({ ...s, fields: s.fields.map((f) => (f.value === HIDDEN_VALUE ? { ...f, value: "" } : f)) }));
  return { mode: "new", item, initial: structuredClone(item), vaultId: vault.id, accountId: vault.accountId };
}

// ───────────── environments (as in the web app's environment.tsx) ─────────────

const NOT_VARIABLES = new Set<Field["type"]>(["file", "passkey", "reference", "address", "creditCardNumber", "creditCardType"]);
export const isVariableField = (f: Field) => !NOT_VARIABLES.has(f.type);
const isBlankVariable = (f: Field) => isVariableField(f) && !f.label.trim() && !f.value;

export type VariableProblem = "missing" | "invalid" | "duplicate";

/** What's wrong with each variable's name, by field id. Blank rows don't count: they aren't saved. */
export function variableProblems(item: Pick<Item, "sections">): Map<string, VariableProblem> {
  const out = new Map<string, VariableProblem>();
  const seen = new Set<string>();
  for (const f of item.sections.flatMap((s) => s.fields)) {
    if (!isVariableField(f) || isBlankVariable(f)) continue;
    const name = f.label.trim();
    if (!name) out.set(f.id, "missing");
    else if (!isEnvName(name)) out.set(f.id, "invalid");
    else if (seen.has(name)) out.set(f.id, "duplicate");
    else seen.add(name);
  }
  return out;
}

const cleanVariables = (sections: Section[]): Section[] =>
  sections.map((s) => ({ ...s, fields: s.fields.filter((f) => !isBlankVariable(f)).map((f) => (isVariableField(f) ? { ...f, label: f.label.trim() } : f)) }));

// ───────────── from a draft to the saved item ─────────────

/** The draft without what isn't worth saving: blank websites, emptied sections, blank variables. It always gets a title. */
export function cleanItem(item: Item): Item {
  const websites = item.websites.filter((w) => w.url.trim()).map((w) => ({ ...w, url: normalizeUrl(w.url) }));
  const sections = item.category === "ENVIRONMENT" ? cleanVariables(item.sections) : item.sections;
  return {
    ...item,
    title: item.title.trim() || (websites[0] ? hostname(websites[0].url) : "") || `Untitled ${CATEGORY_MAP[item.category].name}`,
    websites,
    sections: sections.filter((s, i) => i === 0 || s.fields.length > 0 || s.title.trim() !== ""),
  };
}

/**
 * The draft's fields with what the popup didn't have put back from the stored item: passkeys (they can be removed, not
 * edited) and concealed values it only had a placeholder for. A placeholder is never saved: such a field keeps its
 * stored value and type (else making a hidden value "not secret" would reveal it), and one with nothing stored is
 * left empty.
 */
export function restoreHidden(sections: Section[], stored: Pick<Item, "sections"> | null): Section[] {
  const byId = new Map((stored?.sections ?? []).flatMap((s) => s.fields).map((f) => [f.id, f]));
  return sections.map((s) => ({
    ...s,
    fields: s.fields.flatMap((f): Field[] => {
      const was = byId.get(f.id);
      if (f.type === "passkey" || f.passkey) return was?.passkey ? [{ ...was, label: f.label }] : [];
      if (f.value !== HIDDEN_VALUE) return [f];
      return [was ? { ...f, type: was.type, purpose: was.purpose, value: was.value } : { ...f, value: "" }];
    }),
  }));
}

/** The stored item with the draft's changes. */
export function applyDraft(stored: Item, draft: Item): Item {
  const d = cleanItem(draft);
  return { ...stored, title: d.title, sections: restoreHidden(d.sections, stored), websites: d.websites, notes: d.notes, tags: d.tags, favorite: d.favorite };
}

/** Is there anything in `next` that `stored` doesn't have already? */
export const sameContents = (stored: Item, next: Item): boolean => EDITED.every((k) => JSON.stringify(stored[k]) === JSON.stringify(next[k]));

// ───────────── choices ─────────────

/** Categories for a new item: the ones used most first, then the order the web app shows. */
export function categoriesByUse(items: Iterable<Pick<Item, "category">>): CategoryId[] {
  const uses = new Map<CategoryId, number>();
  for (const i of items) uses.set(i.category, (uses.get(i.category) ?? 0) + 1);
  return [...PICKER_ORDER].sort((a, b) => (uses.get(b) ?? 0) - (uses.get(a) ?? 0) || PICKER_ORDER.indexOf(a) - PICKER_ORDER.indexOf(b));
}

type VaultLike = Pick<Vault, "id"> & { permissions?: number | null; permission?: Vault["permission"] | null };

/**
 * Vaults the draft can be saved in: where I may create items, and for an existing item the one it's in. Moving it
 * takes "Delete items" where it is now, and seeing its passwords (another vault may show them to people this one doesn't).
 */
export function vaultChoices<V extends VaultLike>(vaults: readonly V[], d: Pick<ItemDraft, "mode" | "initial">): V[] {
  if (d.mode === "new") return vaults.filter((v) => vaultCan(v, "create_items"));
  const here = vaults.find((v) => v.id === d.initial.vaultId);
  const mayLeave = vaultCan(here, "edit_items") && vaultCan(here, "delete_items") && vaultCan(here, "view_and_copy_passwords");
  return vaults.filter((v) => v.id === d.initial.vaultId || (mayLeave && vaultCan(v, "create_items")));
}
