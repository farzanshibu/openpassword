/**
 * Text snippets: a shortcut like ";sig" that the desktop app replaces with text while the person types in any app
 * (macOS; apps/desktop/README.md → "Text snippets"). Whatever is saved in an item can be the text: its notes or a field.
 *
 * A snippet is stored in the item itself, in a section with the id "snippet" after the others, so it's encrypted,
 * synced, shared and kept in history like the rest. One text field per shortcut:
 *
 *   { id: "snippet-shortcut",            type: "text", label: "shortcut", value: ";sig" }   types the item's notes
 *   { id: "snippet-shortcut-<field id>", type: "text", label: "shortcut", value: ";iban" }  types that field
 *
 * Apps that don't know about snippets show and keep it as an ordinary section. Copies of an item get new ids and with
 * that no working shortcut, which is right: a shortcut can only mean one text.
 */
import { msg } from "./i18n/index.ts";
import { allFields } from "./items.ts";
import type { Field, Item, ItemData } from "./types.ts";

export const SNIPPET_SECTION = "snippet";
const FIELD = "snippet-shortcut";

export interface Snippet {
  shortcut: string;
  /** the field it types; null: the notes */
  fieldId: string | null;
}

export const MIN_SHORTCUT = 3;
export const MAX_SHORTCUT = 32;

/**
 * Why a shortcut can't be used, or null. It starts with a sign, so that ordinary words never set it off, and has only
 * characters every keyboard layout types with one key press.
 */
export function shortcutProblem(shortcut: string): string | null {
  if (shortcut.length < MIN_SHORTCUT) return msg("Use at least 3 characters, like ;sig");
  if (shortcut.length > MAX_SHORTCUT) return msg("Use at most 32 characters.");
  if (!/^[\x21-\x7e]+$/.test(shortcut)) return msg("Use letters without accents, digits and signs, and no spaces.");
  if (/^[a-z0-9]/i.test(shortcut)) return msg("Start with a sign like ; or / so that ordinary words don't set it off.");
  if (!/[a-z0-9]/i.test(shortcut)) return msg("Add a letter or digit after the sign.");
  return null;
}

/** One contains the other: the shorter one would go off before the longer one is typed, or in the middle of it. */
export const shortcutsClash = (a: string, b: string) => a.includes(b) || b.includes(a);

export function snippetsOf(item: Pick<ItemData, "sections">): Snippet[] {
  const section = item.sections.find((s, n) => n > 0 && s.id === SNIPPET_SECTION);
  return (section?.fields ?? []).flatMap((f) => {
    if (f.type !== "text" || !(f.id === FIELD || f.id.startsWith(`${FIELD}-`))) return [];
    return [{ shortcut: f.value, fieldId: f.id === FIELD ? null : f.id.slice(FIELD.length + 1) }];
  });
}

/** The item with these snippets and no others (one per field). Anything else in the section stays. */
export function withSnippets<T extends Pick<Item, "sections">>(item: T, snippets: readonly Snippet[]): T {
  const at = item.sections.findIndex((s, n) => n > 0 && s.id === SNIPPET_SECTION);
  const others = at > 0 ? item.sections[at].fields.filter((f) => f.id !== FIELD && !f.id.startsWith(`${FIELD}-`)) : [];
  const fields: Field[] = [...snippets.map((s): Field => ({ id: s.fieldId === null ? FIELD : `${FIELD}-${s.fieldId}`, type: "text", label: "shortcut", value: s.shortcut })), ...others];
  const rest = item.sections.filter((_, n) => n !== at);
  if (!fields.length) return { ...item, sections: rest };
  const section = { ...(at > 0 ? item.sections[at] : { id: SNIPPET_SECTION, title: "Text snippet" }), fields };
  return { ...item, sections: at > 0 ? item.sections.map((s, n) => (n === at ? section : s)) : [...item.sections, section] };
}

const TYPEABLE: Field["type"][] = ["text", "multiline", "concealed", "otp", "url", "email", "phone", "date", "monthYear", "creditCardNumber"];
/** The fields a snippet can type. */
export const snippetFields = (item: Pick<ItemData, "sections">): Field[] =>
  item.sections.filter((s, n) => n === 0 || s.id !== SNIPPET_SECTION).flatMap((s) => s.fields.filter((f) => TYPEABLE.includes(f.type)));

/** Does it still have something to type? */
export function snippetHasText(item: Pick<ItemData, "sections" | "notes">, s: Snippet): boolean {
  if (s.fieldId === null) return !!item.notes.trim();
  return !!allFields(item).find((f) => f.id === s.fieldId)?.value;
}

export interface SnippetSource extends Snippet {
  /** other people can edit the item, and with it what its shortcut types */
  shared: boolean;
}

/**
 * Which of these work at the same time. Two that clash are both left out rather than guessing, except that my own beat
 * shared ones: nobody I share a vault with can take over a shortcut of mine.
 */
export function workingSnippets(list: readonly SnippetSource[]): boolean[] {
  const valid = list.map((s) => !shortcutProblem(s.shortcut));
  const clashes = (n: number, shared: boolean) => list.some((o, m) => m !== n && valid[m] && o.shared === shared && shortcutsClash(o.shortcut, list[n].shortcut));
  const own = list.map((s, n) => valid[n] && !s.shared && !clashes(n, false));
  return list.map((s, n) => own[n] || (valid[n] && s.shared && !clashes(n, true) && !clashes(n, false)));
}
