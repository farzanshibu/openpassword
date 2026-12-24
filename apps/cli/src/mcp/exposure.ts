/**
 * What an AI agent is allowed to see: the vaults and environments the server was limited to (--vault,
 * --environment), and vault names made safe to hand to a model.
 */
import type { Field, Item, Section, Vault } from "@openpassword/core";
import { isTemplate } from "@openpassword/core";
import { findEnvironment, listEnvironments } from "@openpassword/sdk/environments";
import { OpenPasswordError } from "@openpassword/sdk/errors";
import { fieldReference, REF_SCHEME } from "@openpassword/sdk/refs";
import { findVault, type Data } from "@openpassword/sdk/lookup";

export interface Limits {
  /** vault names or ids; empty = every vault the account can read */
  vaults: string[];
  /** environment names, ids or "vault/name"; empty = no limit. When set, nothing but these is visible. */
  environments: string[];
}

export function findLimitedEnvironment(d: Data, q: string): Item {
  const slash = q.indexOf("/");
  if (slash > 0 && !d.items[q]) return findEnvironment(d, q.slice(slash + 1), findVault(d, q.slice(0, slash)));
  return findEnvironment(d, q);
}

/**
 * The part of the account the limits allow. A limit that matches nothing, or more than one thing, is an error
 * rather than being skipped: the agent must never see more than what was asked for.
 */
export function exposed(d: Data, limits: Limits): Data {
  let vaults = d.vaults;
  let items = Object.values(d.items).filter((i) => !i.trashedAt && !isTemplate(i));
  if (limits.vaults.length) {
    const ids = new Set(limits.vaults.map((q) => findVault(d, q).id));
    vaults = vaults.filter((v) => ids.has(v.id));
    items = items.filter((i) => ids.has(i.vaultId));
  }
  if (limits.environments.length) {
    const scoped: Data = { vaults, items: Object.fromEntries(items.map((i) => [i.id, i])) };
    const ids = new Set(limits.environments.map((q) => findLimitedEnvironment(scoped, q).id));
    items = items.filter((i) => ids.has(i.id));
    const used = new Set(items.map((i) => i.vaultId));
    vaults = vaults.filter((v) => used.has(v.id));
  }
  return { vaults, items: Object.fromEntries(items.map((i) => [i.id, i])) };
}

export { findEnvironment, listEnvironments };

/** Control, bidirectional-override, zero-width and "tag" characters: invisible ways to smuggle instructions. */
const INVISIBLE = /[\u0000-\u001f\u007f-\u009f\u00ad\u061c\u180e\u200b-\u200f\u2028-\u202e\u2060-\u206f\ufeff\ufff9-\ufffb\u{e0000}-\u{e007f}]/gu;

/** A name from the vault (title, label, vault name…) as one short line of visible text. */
export function clean(s: string, max = 200): string {
  const out = s.replace(INVISIBLE, " ").replace(/\s+/g, " ").trim();
  return out.length > max ? out.slice(0, max - 1) + "…" : out;
}

/**
 * The opw:// reference of a field. Names that would be expanded or misread where the reference is used ($VAR,
 * {{ }}, invisible characters, very long titles) are replaced by ids.
 */
export function safeReference(d: Data, item: Item, section: Section, field: Field): string {
  const ref = fieldReference(d, item, section, field);
  if (!/[${}]/.test(ref) && clean(ref, 400) === ref) return ref;
  const enc = (s: string) => encodeURIComponent(s);
  const path = section === item.sections[0] ? [item.vaultId, item.id, field.id] : [item.vaultId, item.id, section.id, field.id];
  return REF_SCHEME + path.map(enc).join("/");
}

export const vaultName = (d: Data, id: string): string => d.vaults.find((v: Vault) => v.id === id)?.name ?? id;

export const forbidden = (message: string, hint?: string) => new OpenPasswordError("forbidden", message, { hint });
