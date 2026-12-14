/** Category names on the command line: "login", "Secure Note", "secure-note", "SECURE_NOTE", "API Credentials"… */
import { CATEGORIES, CATEGORY_MAP, type CategoryId } from "@openpassword/core";
import { invalid } from "./errors.ts";

const norm = (s: string) => s.toLowerCase().replace(/[^a-z0-9]/g, "");

/** kebab-case name used in `item template list` and completion */
export const categorySlug = (id: CategoryId) => id.toLowerCase().replace(/_/g, "-");

export function parseCategory(input: string): CategoryId {
  const n = norm(input);
  const hit = CATEGORIES.find((c) => [c.id, c.name, c.plural].some((x) => norm(x) === n)) ?? (n === "note" ? CATEGORY_MAP.SECURE_NOTE : n === "ssn" ? CATEGORY_MAP.SOCIAL_SECURITY_NUMBER : n === "wifi" ? CATEGORY_MAP.WIRELESS_ROUTER : undefined);
  if (!hit) throw invalid(`Unknown category "${input}"`, `Categories: ${CATEGORIES.map((c) => categorySlug(c.id)).join(", ")}`);
  return hit.id;
}

export const categoryName = (id: CategoryId) => CATEGORY_MAP[id]?.name ?? id;
