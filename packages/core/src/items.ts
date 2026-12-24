import { CATEGORY_MAP, templateSections } from "./categories.ts";
import { newId } from "./crypto.ts";
import { getLocale, t } from "./i18n/index.ts";
import type { CategoryId, Field, Item, ItemData, ItemVersion, Website } from "./types.ts";

export const HISTORY_LIMIT = 30;
export const TRASH_RETENTION_DAYS = 30;

export function newWebsite(url = ""): Website {
  return { id: newId(), url, label: "website", autofill: "default" };
}

export function newItem(category: CategoryId, vaultId: string, userId?: string): Item {
  const now = Date.now();
  return {
    id: newId(),
    vaultId,
    version: 0,
    title: "",
    category,
    sections: templateSections(category),
    websites: CATEGORY_MAP[category].website ? [newWebsite()] : [],
    notes: "",
    tags: [],
    favorite: false,
    createdAt: now,
    updatedAt: now,
    createdBy: userId,
    updatedBy: userId,
    archivedAt: null,
    trashedAt: null,
    history: [],
  };
}

export const allFields = (item: Pick<ItemData, "sections">): Field[] => item.sections.flatMap((s) => s.fields);

export function fieldByPurpose(item: Pick<ItemData, "sections">, purpose: "USERNAME" | "PASSWORD"): Field | undefined {
  return allFields(item).find((f) => f.purpose === purpose);
}

export function fieldByLabel(item: Pick<ItemData, "sections">, label: string): Field | undefined {
  const l = label.toLowerCase();
  return allFields(item).find((f) => f.label.toLowerCase() === l);
}

export const getUsername = (item: Pick<ItemData, "sections">) =>
  fieldByPurpose(item, "USERNAME")?.value || "";
export const getPassword = (item: Pick<ItemData, "sections">) =>
  fieldByPurpose(item, "PASSWORD")?.value || "";
export const getOtpField = (item: Pick<ItemData, "sections">) =>
  allFields(item).find((f) => f.type === "otp" && f.value);

export function primaryUrl(item: Pick<ItemData, "websites">): string {
  return item.websites.find((w) => w.url)?.url || "";
}

export function hostname(url: string): string {
  try {
    const u = new URL(/^[a-z][a-z0-9+.-]*:\/\//i.test(url) ? url : `https://${url}`);
    return u.hostname.replace(/^www\./, "");
  } catch {
    return url;
  }
}

/**
 * The domain whose logo represents a website (for the server's /api/icons lookup), or null for addresses that
 * have no public logo (IP addresses, localhost, intranet names, non-web schemes).
 */
export function iconDomain(url: string): string | null {
  const u = url.trim();
  if (!u || (/^[a-z][a-z0-9+.-]*:/i.test(u) && !/^https?:/i.test(u))) return null;
  const host = hostname(u).toLowerCase().replace(/\.$/, "");
  if (!host || !host.includes(".") || host.endsWith(".local") || host.endsWith(".internal") || host === "localhost") return null;
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host) || host.includes(":") || !/^[a-z0-9.-]+$/.test(host)) return null;
  return host;
}

export function normalizeUrl(url: string): string {
  const u = url.trim();
  if (!u) return u;
  return /^[a-z][a-z0-9+.-]*:/i.test(u) ? u : `https://${u}`;
}

export function cardLast4(num: string): string {
  const d = num.replace(/\D/g, "");
  return d.slice(-4);
}

export function detectCardType(num: string): string | null {
  const d = num.replace(/\D/g, "");
  if (/^4/.test(d)) return "Visa";
  if (/^(5[1-5]|2[2-7])/.test(d)) return "Mastercard";
  if (/^3[47]/.test(d)) return "American Express";
  if (/^(6011|65|64[4-9])/.test(d)) return "Discover";
  if (/^3(0[0-5]|[68])/.test(d)) return "Diners Club";
  if (/^35/.test(d)) return "JCB";
  if (/^62/.test(d)) return "UnionPay";
  if (/^(50|5[6-9]|6)/.test(d)) return "Maestro";
  return null;
}

export function formatCardNumber(num: string): string {
  const d = num.replace(/\D/g, "");
  if (/^3[47]/.test(d)) return [d.slice(0, 4), d.slice(4, 10), d.slice(10, 15)].filter(Boolean).join(" ");
  return d.replace(/(.{4})/g, "$1 ").trim();
}

export function itemSubtitle(item: ItemData): string {
  const def = CATEGORY_MAP[item.category];
  if (item.category === "CREDIT_CARD") {
    const n = fieldByLabel(item, "number")?.value;
    const type = fieldByLabel(item, "type")?.value || (n ? detectCardType(n) : null);
    if (n) return `${type ? type + " " : ""}•••• ${cardLast4(n)}`;
  }
  if (item.category === "IDENTITY") {
    const name = [fieldByLabel(item, "first name")?.value, fieldByLabel(item, "last name")?.value].filter(Boolean).join(" ");
    if (name) return name;
  }
  if (item.category === "DOCUMENT" || item.category === "SSH_KEY") {
    const f = allFields(item)[0];
    if (f?.file) return f.file.name;
    if (f?.type === "sshKey" && f.value) return t("SSH key");
  }
  for (const label of def.subtitle) {
    const v = fieldByLabel(item, label)?.value;
    if (v) return v;
  }
  if (item.category === "SECURE_NOTE" && item.notes) return item.notes.split("\n")[0].slice(0, 80);
  if (item.category === "LOGIN" || item.category === "PASSWORD") {
    const url = primaryUrl(item);
    if (url) return hostname(url);
  }
  return "";
}

export function searchText(item: ItemData): string {
  const parts = [item.title, item.notes, ...item.tags, ...item.websites.map((w) => w.url)];
  for (const f of allFields(item)) {
    if (f.type === "concealed" || f.type === "otp" || f.type === "sshKey" || f.type === "passkey") continue;
    if (f.type === "creditCardNumber") {
      parts.push(cardLast4(f.value));
      continue;
    }
    parts.push(f.value, f.file?.name ?? "");
    if (f.address) parts.push(...Object.values(f.address));
  }
  return parts.join("\n").toLowerCase();
}

/** a word, a "quoted phrase", or a filter: =passkey, =vault:Personal, =tag:"two words" */
const TERM_RE = /=([a-z0-9-]+)(?::(?:"([^"]*)"?|([^\s"]*)))?(?=\s|$)|"([^"]+)"|[^\s"]+/g;

/** `=name` or `=name:value` in a search; null when there's no such filter (the text is then searched for as is) */
function searchFilter(item: ItemData & { vaultId?: string }, name: string, value: string, vaultName?: (id: string) => string | undefined): boolean | null {
  switch (name) {
    case "passkey":
    case "passkeys":
      return allFields(item).some((f) => f.type === "passkey" && !!f.passkey);
    case "otp":
    case "2fa":
      return !!getOtpField(item);
    case "favorite":
    case "favorites":
      return item.favorite;
    case "file":
    case "files":
      return allFields(item).some((f) => !!f.file);
    case "location":
      return !!item.locations?.length;
    case "untagged":
      return !item.tags.length;
    case "tag":
      return !value || item.tags.some((t) => t.toLowerCase() === value || t.toLowerCase().startsWith(`${value}/`));
    case "vault":
      return !value || (vaultName?.(item.vaultId ?? "") ?? "").toLowerCase().startsWith(value);
    default:
      return null;
  }
}

/** `vaultName` gives the names =vault:… looks at */
export function matchesQuery(item: ItemData & { id?: string; vaultId?: string }, query: string, vaultName?: (id: string) => string | undefined): boolean {
  const q = query.trim().toLowerCase();
  if (!q) return true;
  if (item.id && item.id.toLowerCase() === q) return true;
  const text = searchText(item);
  // "double quotes" look up an exact phrase; the rest are words in any order, and filters
  return [...q.matchAll(TERM_RE)].every((m) => (m[1] ? searchFilter(item, m[1], (m[2] ?? m[3] ?? "").trim(), vaultName) : null) ?? text.includes(m[4] ?? m[0]));
}

export type SortKey = "title" | "createdAt" | "updatedAt" | "category";
export type SortDir = "asc" | "desc";

export function sortItems<T extends Item>(items: T[], key: SortKey, dir: SortDir): T[] {
  const m = dir === "asc" ? 1 : -1;
  return [...items].sort((a, b) => {
    let r = 0;
    if (key === "title") r = a.title.localeCompare(b.title, undefined, { sensitivity: "base", numeric: true });
    else if (key === "category")
      r = t(CATEGORY_MAP[a.category].name).localeCompare(t(CATEGORY_MAP[b.category].name)) || a.title.localeCompare(b.title);
    else r = a[key] - b[key];
    return r * m || a.id.localeCompare(b.id);
  });
}

export interface ItemGroup<T> {
  label: string;
  items: T[];
}

export function groupItems<T extends Item>(items: T[], key: SortKey): ItemGroup<T>[] {
  const groups: ItemGroup<T>[] = [];
  const labelOf = (i: T): string => {
    if (key === "title") {
      const c = i.title.trim().charAt(0).toUpperCase();
      return /[A-Z]/.test(c) ? c : "#";
    }
    if (key === "category") return t(CATEGORY_MAP[i.category].plural);
    const d = new Date(i[key]);
    return d.toLocaleString(getLocale(), { month: "long", year: "numeric" }).toUpperCase();
  };
  for (const i of items) {
    const l = labelOf(i);
    const last = groups[groups.length - 1];
    if (last && last.label === l) last.items.push(i);
    else groups.push({ label: l, items: [i] });
  }
  return groups;
}

/** Push the previous saved state of an item into its history (called before overwriting). */
export function withHistory(prev: Item, next: Item, userId?: string): Item {
  const { history, shares: _shares, id: _id, vaultId: _v, version: _ver, ...snapshot } = prev;
  void _shares;
  void _id;
  void _v;
  void _ver;
  const entry: ItemVersion = { savedAt: prev.updatedAt, savedBy: prev.updatedBy, snapshot };
  return {
    ...next,
    updatedAt: Date.now(),
    updatedBy: userId,
    history: [entry, ...(history ?? [])].slice(0, HISTORY_LIMIT),
  };
}

/** Previous values of the item's password field, newest first. */
export function passwordHistory(item: Item): { value: string; changedAt: number }[] {
  const out: { value: string; changedAt: number }[] = [];
  let current = getPassword(item);
  for (const v of item.history) {
    const old = getPassword(v.snapshot);
    if (old && old !== current) {
      out.push({ value: old, changedAt: v.savedAt });
      current = old;
    }
  }
  return out;
}

export function duplicateItem(item: Item): Item {
  const now = Date.now();
  const clone: Item = JSON.parse(JSON.stringify(item));
  return {
    ...clone,
    id: newId(),
    version: 0,
    title: `${item.title} (copy)`,
    createdAt: now,
    updatedAt: now,
    history: [],
    shares: [],
    archivedAt: null,
    trashedAt: null,
    // A passkey belongs to exactly one item: copies don't get it.
    sections: clone.sections.map((s) => ({ ...s, id: s.id === "main" ? "main" : newId(), fields: s.fields.filter((f) => f.type !== "passkey").map((f) => ({ ...f, id: newId() })) })),
    websites: clone.websites.map((w) => ({ ...w, id: newId() })),
  };
}

export interface TagNode {
  name: string;
  path: string;
  children: TagNode[];
  count: number;
}

/** Tags use "/" for nesting, e.g. "Work/Clients/Acme". */
export function buildTagTree(items: Pick<ItemData, "tags">[]): TagNode[] {
  const root: TagNode = { name: "", path: "", children: [], count: 0 };
  for (const item of items) {
    const seen = new Set<string>();
    for (const tag of item.tags) {
      const parts = tag.split("/").map((p) => p.trim()).filter(Boolean);
      let node = root;
      let path = "";
      for (const part of parts) {
        path = path ? `${path}/${part}` : part;
        let child = node.children.find((c) => c.name === part);
        if (!child) {
          child = { name: part, path, children: [], count: 0 };
          node.children.push(child);
        }
        if (!seen.has(path)) {
          child.count++;
          seen.add(path);
        }
        node = child;
      }
    }
  }
  const sort = (n: TagNode) => {
    n.children.sort((a, b) => a.name.localeCompare(b.name));
    n.children.forEach(sort);
  };
  sort(root);
  return root.children;
}

export function itemHasTag(item: Pick<ItemData, "tags">, path: string): boolean {
  return item.tags.some((t) => t === path || t.startsWith(path + "/"));
}

export function renameTagInItem<T extends Pick<ItemData, "tags">>(item: T, from: string, to: string): T {
  const tags = item.tags.map((t) => (t === from ? to : t.startsWith(from + "/") ? to + t.slice(from.length) : t));
  return { ...item, tags: [...new Set(tags.filter(Boolean))] };
}

export function isEmptyField(f: Field): boolean {
  if (f.type === "file") return !f.file;
  if (f.type === "passkey") return !f.passkey;
  if (f.type === "address") return !f.address || Object.values(f.address).every((v) => !v);
  if (f.type === "reference") return !f.ref;
  return !f.value;
}
