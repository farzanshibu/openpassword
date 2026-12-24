import { CATEGORIES, t } from "@openpassword/core";

/** Field labels, section titles and menu choices that come from the item templates (stored in English). */
const BUILT_IN = new Set<string>([
  "password",
  "website",
  "passkey",
  "file",
  "notes",
  "one-time password",
  ...CATEGORIES.flatMap((c) => [...c.fields, ...c.sections.flatMap((s) => s.fields)].flatMap((f) => [f.label, ...(f.options ?? [])])),
  ...CATEGORIES.flatMap((c) => c.sections.map((s) => s.title)),
]);

/** A field label / section title / choice as shown: template texts are translated, the person's own are left alone. */
export const builtIn = (text: string): string => (BUILT_IN.has(text) ? t(text) : text);
