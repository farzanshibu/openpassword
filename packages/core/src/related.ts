/**
 * Related items: links between items, stored as "reference" fields (the field type "Sign in with" also uses) in a
 * "Related Items" section of the item that makes the link, with `related: true` so they aren't read as sign-in
 * methods. Links are one field in one item, but apps show them in both directions: the linked item lists the
 * items that link to it ("back-links"), computed from the items the app can decrypt.
 *
 * A link can point to an item in another vault; people who can't open that vault see "Item not available".
 */
import { newId } from "./crypto.ts";
import type { Field, Item, Section } from "./types.ts";

export const RELATED_SECTION_TITLE = "Related Items";
export const RELATED_FIELD_LABEL = "related item";

export const isRelatedField = (f: Pick<Field, "type" | "related" | "ref">): boolean => f.type === "reference" && !!f.related && !!f.ref;

/** Ids of the items this item links to (in order, without duplicates). */
export function relatedItemIds(item: Pick<Item, "sections">): string[] {
  const out: string[] = [];
  for (const s of item.sections) for (const f of s.fields) if (isRelatedField(f) && !out.includes(f.ref!)) out.push(f.ref!);
  return out;
}

export function relatedItemField(targetId: string, label = RELATED_FIELD_LABEL): Field {
  return { id: newId(), type: "reference", label, value: "", ref: targetId, related: true };
}

/** Links `item` to `targetId` (in its Related Items section, created when missing). Unchanged when already linked. */
export function addRelatedItem<T extends Pick<Item, "id" | "sections">>(item: T, targetId: string): T {
  if (targetId === item.id || relatedItemIds(item).includes(targetId)) return item;
  const field = relatedItemField(targetId);
  const i = item.sections.findIndex((s) => s.title === RELATED_SECTION_TITLE);
  const sections: Section[] =
    i >= 0
      ? item.sections.map((s, n) => (n === i ? { ...s, fields: [...s.fields, field] } : s))
      : [...item.sections, { id: newId(), title: RELATED_SECTION_TITLE, fields: [field] }];
  return { ...item, sections };
}

/** Removes the link to `targetId`, and the Related Items section when it's left empty. */
export function removeRelatedItem<T extends Pick<Item, "sections">>(item: T, targetId: string): T {
  const sections = item.sections
    .map((s) => ({ ...s, fields: s.fields.filter((f) => !(isRelatedField(f) && f.ref === targetId)) }))
    .filter((s) => !(s.title === RELATED_SECTION_TITLE && s.fields.length === 0));
  return { ...item, sections };
}

export interface RelatedLink {
  /** the other item */
  itemId: string;
  /** "to": this item links to it; "from": it links to this item; "both": each links to the other */
  direction: "to" | "from" | "both";
  /** the link is a "Sign in with" reference rather than a related-item link */
  signIn?: boolean;
}

/**
 * Every item related to `item`, in both directions: the items it links to and the items (among `items`) that
 * link to it, with related-item links and "Sign in with" references.
 */
export function relatedLinks(item: Pick<Item, "id" | "sections">, items: Record<string, Pick<Item, "id" | "sections" | "trashedAt">>): RelatedLink[] {
  const out = new Map<string, RelatedLink>();
  for (const id of relatedItemIds(item)) out.set(id, { itemId: id, direction: "to" });
  for (const other of Object.values(items)) {
    if (other.id === item.id || other.trashedAt) continue;
    for (const s of other.sections) {
      for (const f of s.fields) {
        if (f.type !== "reference" || f.ref !== item.id) continue;
        const prev = out.get(other.id);
        if (prev) {
          if (prev.direction === "to") prev.direction = "both";
        } else out.set(other.id, { itemId: other.id, direction: "from", ...(f.related ? {} : { signIn: true }) });
      }
    }
  }
  return [...out.values()];
}
