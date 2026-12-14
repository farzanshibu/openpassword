/**
 * Environments (core's environments.ts: an item of category ENVIRONMENT whose fields are named variables), looked up
 * and checked the same way by `opw environment`, `opw run --environment`, `opw connect` and the SDK.
 *
 * Values are used exactly as stored: opw:// references inside them aren't followed. Following them would let anyone
 * who can edit a shared environment pull secrets from the reader's other vaults into a program they control.
 */
import { environmentVariables, vaultCan, type EnvVariable, type Item, type Vault } from "@openpassword/core";
import { OpenPasswordError, notFound } from "./errors.ts";
import { findItem, type Data } from "./lookup.ts";

/** Environments in `d` (not archived, not in Recently Deleted), by name. */
export function listEnvironments(d: Data, vault?: Vault | null): Item[] {
  return Object.values(d.items)
    .filter((i) => i.category === "ENVIRONMENT" && !i.trashedAt && !i.archivedAt && (!vault || i.vaultId === vault.id))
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
