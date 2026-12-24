/**
 * Environments (core's environments.ts: an item of category ENVIRONMENT whose fields are named variables), looked up
 * and checked the same way by `opw environment`, `opw run --environment`, `opw connect` and the SDK.
 *
 * Values are used exactly as stored: opw:// references inside them aren't followed. Following them would let anyone
 * who can edit a shared environment pull secrets from the reader's other vaults into a program they control.
 */
import { environmentVariables, isEnvName, isTemplate, vaultCan, type EnvVariable, type Field, type Item, type ItemData, type Vault } from "@openpassword/core";
import { OpenPasswordError, invalid, notFound } from "./errors.ts";
import { findItem, type Data } from "./lookup.ts";

/** Environments in `d` (not archived, not in Recently Deleted, not templates), by name. */
export function listEnvironments(d: Data, vault?: Vault | null): Item[] {
  return Object.values(d.items)
    .filter((i) => i.category === "ENVIRONMENT" && !i.trashedAt && !i.archivedAt && !isTemplate(i) && (!vault || i.vaultId === vault.id))
    .sort((a, b) => a.title.localeCompare(b.title, undefined, { sensitivity: "base", numeric: true }) || a.id.localeCompare(b.id));
}

/** By id or name, among environments only (archived ones too, when nothing active matches). */
export function findEnvironment(d: Data, q: string, vault?: Vault | null): Item {
  const items = Object.fromEntries(Object.entries(d.items).filter(([, i]) => i.category === "ENVIRONMENT" && !i.trashedAt));
  try {
    return findItem({ vaults: d.vaults, items }, q, { vault, includeArchived: true });
  } catch (e) {
    if (!(e instanceof OpenPasswordError) || e.code !== "not_found") throw e;
    const names = listEnvironments(d, vault).map((i) => i.title);
    throw notFound(`No environment "${q}"${vault ? ` in vault "${vault.name}"` : ""}`, names.length ? `Environments: ${names.join(", ")}` : "There are no environments yet.");
  }
}

/**
 * The variables with their values, for using them: refused when some are secret and the vault permissions don't
 * include "View and copy passwords" (the same rule opw:// references follow, see docs/vault-permissions.md).
 */
export function readableVariables(d: Data, item: Item): EnvVariable[] {
  const vars = environmentVariables(item);
  const vault = d.vaults.find((v) => v.id === item.vaultId);
  if (vars.some((v) => v.secret) && !vaultCan(vault, "view_and_copy_passwords")) {
    throw new OpenPasswordError("forbidden", `Your permissions in "${vault?.name ?? item.vaultId}" don't include viewing and copying passwords, which the secret variables of "${item.title}" need.`);
  }
  return vars;
}

/** One variable with its value, under the same rule: only a secret one needs the permission. */
export function readableVariable(d: Data, item: Item, name: string): EnvVariable {
  const v = environmentVariables(item).find((x) => x.name === name);
  // not echoed unless it looks like a name: it may be a secret pasted by itself
  if (!v) throw notFound(`"${item.title}" has no variable ${isEnvName(name) ? name : "by that name"}.`);
  return v.secret ? readableVariables(d, item).find((x) => x.name === name)! : v;
}

const holds = (f: Field, name: string) => environmentVariables({ sections: [{ id: "", title: "", fields: [f] }] }).some((v) => v.name === name);

/** The environment with a variable renamed, where it was. The new name must be free. */
export function renameEnvironmentVariable<T extends ItemData>(item: T, from: string, to: string): T {
  const names = environmentVariables(item).map((v) => v.name);
  if (!names.includes(from)) throw notFound(`The environment has no variable ${from}.`);
  if (from === to) return item;
  if (!isEnvName(to)) throw invalid("Invalid variable name", "Letters, digits, _ . and -, not starting with a digit, . or -.");
  if (names.includes(to)) throw invalid(`There's already a variable ${to}.`);
  let done = false;
  const fields = (list: Field[]) =>
    list.flatMap((f): Field[] => {
      if (!holds(f, from)) return [f];
      // a second field with the old name was ignored until now: it mustn't come back
      if (done) return [];
      done = true;
      return [{ ...f, label: to }];
    });
  return { ...item, sections: item.sections.map((s) => ({ ...s, fields: fields(s.fields) })) };
}

/** Refuses a name another environment of the vault has (names are compared without case). */
export function requireFreeEnvironmentName(d: Data, vault: Vault, name: string, selfId?: string): void {
  if (listEnvironments(d, vault).some((i) => i.id !== selfId && i.title.toLowerCase() === name.toLowerCase())) {
    throw invalid(`There's already an environment "${name}" in "${vault.name}".`);
  }
}
