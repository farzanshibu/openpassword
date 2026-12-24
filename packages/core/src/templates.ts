/**
 * Item templates: an ordinary item with `template` set, used as a starting point for new ones. Being an item, it is
 * encrypted, synced, shared through its vault and kept in history like any other; the apps show templates in their
 * own list and leave them out of everything else (search, filling, Watchtower, counts).
 */
import { newId } from "./crypto.ts";
import { newItem, newWebsite } from "./items.ts";
import { isRelatedField } from "./related.ts";
import type { Field, Item, ItemData, Section } from "./types.ts";

export const isTemplate = (item: Pick<ItemData, "template">): boolean => item.template === true;

/** Templates that can be used, by title. */
export const activeTemplates = (items: Iterable<Item>): Item[] =>
  [...items].filter((i) => isTemplate(i) && !i.trashedAt && !i.archivedAt).sort((a, b) => a.title.localeCompare(b.title));

const EMPTY_ADDRESS = { street: "", city: "", state: "", zip: "", country: "" };

function emptyField(f: Field): Field {
  const { id: _id, value: _value, address, file: _file, ref: _ref, passkey: _passkey, signIn, ...rest } = f;
  return { ...rest, id: newId(), value: "", ...(address ? { address: { ...EMPTY_ADDRESS } } : {}), ...(signIn ? { signIn: { provider: signIn.provider } } : {}) };
}

/** Section ids are fresh, except the main section's. */
const mapSections = (sections: Section[], fields: (f: Field) => Field[]): Section[] =>
  sections.map((s) => ({ ...s, id: s.id === "main" ? "main" : newId(), fields: s.fields.flatMap(fields) }));

/**
 * A template with an item's layout: its sections, field names and types, websites and tags. Nothing that was typed into
 * the item is kept: no values, notes, files, passkeys, places or links.
 */
export function makeTemplate(item: Item, title = item.title, userId?: string): Item {
  return {
    ...newItem(item.category, item.vaultId, userId),
    template: true,
    title,
    sections: mapSections(item.sections, (f) => (f.type === "passkey" || f.type === "file" || isRelatedField(f) ? [] : [emptyField(f)])).filter((s, n) => n === 0 || s.fields.length || !item.sections[n].fields.length),
    websites: item.websites.map((w) => ({ ...newWebsite(w.url), label: w.label, autofill: w.autofill })),
    tags: [...item.tags],
  };
}

/**
 * A new, untitled item that starts as a copy of a template, with what was filled in there. Passkeys, files and SSH
 * keys belong to one item, so they aren't copied.
 */
export function itemFromTemplate(template: Item, vaultId: string, userId?: string): Item {
  const copy: Item = JSON.parse(JSON.stringify(template));
  return {
    ...newItem(template.category, vaultId, userId),
    sections: mapSections(copy.sections, (f) => (f.type === "passkey" || f.type === "file" ? [] : f.type === "sshKey" ? [emptyField(f)] : [{ ...f, id: newId() }])),
    websites: copy.websites.length ? copy.websites.map((w) => ({ ...w, id: newId() })) : newItem(template.category, vaultId).websites,
    notes: copy.notes,
    tags: copy.tags,
    ...(copy.locations?.length ? { locations: copy.locations.map((l) => ({ ...l, id: newId() })) } : {}),
  };
}
