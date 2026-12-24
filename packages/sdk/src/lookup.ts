/** Finding vaults and items by name or id. Ambiguous names are errors that list the candidates' ids. */
import { hostname, isTemplate, primaryUrl, type Item, type Vault, vaultCan } from "@openpassword/core";
import { ambiguous, invalid, notFound, OpenPasswordError } from "./errors.ts";

export interface Data {
  vaults: Vault[];
  items: Record<string, Item>;
}

const eq = (a: string, b: string) => a.trim().toLowerCase() === b.trim().toLowerCase();

export function findVault(d: Data, q: string): Vault {
  const byId = d.vaults.find((v) => v.id === q);
  if (byId) return byId;
  const hits = d.vaults.filter((v) => eq(v.name, q));
  if (hits.length === 1) return hits[0];
  if (hits.length > 1) throw ambiguousError("vault", q, hits.map((v) => `${v.id}  ${v.name}`));
  throw notFound(`No vault "${q}"`, `Vaults: ${d.vaults.map((v) => v.name).join(", ") || "none"}`);
}

export interface ItemQuery {
  vault?: Vault | null;
  /** consider archived items when nothing active matches (default true) */
  includeArchived?: boolean;
  /** consider items in Recently Deleted too */
  includeTrashed?: boolean;
  /** look among item templates only; without it a template is found by id, never by name */
  templates?: boolean;
}

export const isTrashed = (i: Item) => !!i.trashedAt;
export const isArchived = (i: Item) => !i.trashedAt && !!i.archivedAt;

/** By id, then by title (active items first, then archived), then by website host ("github.com"). */
export function findItem(d: Data, q: string, o: ItemQuery = {}): Item {
  const inScope = (i: Item) => !o.vault || i.vaultId === o.vault.id;
  const byId = d.items[q];
  if (byId && inScope(byId) && (!o.templates || isTemplate(byId))) return byId;
  const visible = Object.values(d.items).filter((i) => inScope(i) && isTemplate(i) === !!o.templates && (o.includeTrashed || !i.trashedAt));
  const tiers = [visible.filter((i) => !i.trashedAt && !i.archivedAt), visible.filter((i) => isArchived(i) || (o.includeTrashed && isTrashed(i)))];
  if (o.includeArchived === false) tiers.pop();
  for (const list of tiers) {
    const hits = list.filter((i) => eq(i.title, q));
    if (hits.length === 1) return hits[0];
    if (hits.length > 1) throw ambiguousError("item", q, hits.map((i) => describe(d, i)));
  }
  for (const list of tiers) {
    const hits = list.filter((i) => i.websites.some((w) => w.url && eq(hostname(w.url), q)));
    if (hits.length === 1) return hits[0];
    if (hits.length > 1) throw ambiguousError("item", q, hits.map((i) => describe(d, i)));
  }
  if (o.templates) throw notFound(`No template "${q}"${o.vault ? ` in vault "${o.vault.name}"` : ""}`, "Use the template's name or id.");
  throw notFound(`No item "${q}"${o.vault ? ` in vault "${o.vault.name}"` : ""}`, "Use the item's name or id.");
}

function describe(d: Data, i: Item) {
  const v = d.vaults.find((x) => x.id === i.vaultId);
  const url = primaryUrl(i);
  return `${i.id}  ${i.title}  (vault ${v?.name ?? i.vaultId}${url ? `, ${hostname(url)}` : ""}${i.trashedAt ? ", deleted" : i.archivedAt ? ", archived" : ""})`;
}

function ambiguousError(kind: string, q: string, list: string[]): OpenPasswordError {
  return ambiguous(`More than one ${kind} matches "${q}":\n  ${list.join("\n  ")}`, `Use the ${kind} id instead${kind === "item" ? ", or name the vault" : ""}.`);
}

/** The vault a new item goes into: the one asked for, else the Personal vault, else the only vault that can be edited. */
export function defaultVault(d: Data, q: string | undefined, how = "name a vault"): Vault {
  if (q) return findVault(d, q);
  const personal = d.vaults.find((v) => v.type === "personal");
  if (personal) return personal;
  const editable = d.vaults.filter((v) => vaultCan(v, "create_items"));
  if (editable.length === 1) return editable[0];
  if (editable.length) throw invalid(`Choose a vault: ${how}.`, `Vaults you can edit: ${editable.map((v) => v.name).join(", ")}`);
  throw new OpenPasswordError("forbidden", "You can't add items to any vault.");
}
