/**
 * What the CLI command and the MCP tool share: which items can be changed, the policy every page is checked against,
 * where to start, the first recipe, and the model (with its key from the environment, or from the vault through an
 * opw:// reference).
 */
import { DEFAULT_GENERATOR, fieldByPurpose, getOtpField, getPassword, getUsername, normalizeUrl, parseOtp, totp, vaultCan, type GeneratorOptions, type Item, type Vault } from "@openpassword/core";
import type { Credentials } from "../mcp/signin/flow.ts";
import { isLoginLike, itemMatch, pageProblem } from "../mcp/signin/policy.ts";
import { pendingOf } from "./pending.ts";
import { KEY_VARIABLES, makeProvider, type ModelProvider, type ModelSpec } from "./providers.ts";
import { startPages } from "./rules.ts";

/** The item's websites a password change may use: http(s), not set to "never fill". */
export function changeWebsites(item: Item): string[] {
  return item.websites
    .filter((w) => w.url.trim() && w.autofill !== "never")
    .map((w) => normalizeUrl(w.url))
    .filter((u) => !pageProblem(u));
}

/** Why this item's password can't be changed on its website, or null. */
export function changeProblem(item: Item, vault: Vault | undefined): string | null {
  if (!isLoginLike(item)) return "it isn't a login or password item";
  if (item.trashedAt || item.archivedAt) return "it is archived or deleted";
  if (!vaultCan(vault, "edit_items")) return `you can't edit items in "${vault?.name ?? "its vault"}" (needs "Edit items")`;
  if (!fieldByPurpose(item, "PASSWORD") || !getPassword(item)) return "it has no password to change";
  if (!changeWebsites(item).length) return "it has no website (https, or this machine) to change it on";
  if (pendingOf(item)) return "a change of its password is still unconfirmed";
  return null;
}

/** Every page: HTTPS (or this machine), one of the login's websites by the extension's rules, and what `extra` allows. */
export function changePolicy(item: Item, extra?: (url: string) => string | null): (url: string) => string | null {
  return (url) => pageProblem(url) ?? (itemMatch(item, url) ? null : "it isn't one of this login's websites") ?? extra?.(url) ?? null;
}

export function changeStarts(item: Item, given?: string): string[] {
  return startPages(changeWebsites(item), given);
}

/** The recipe of the first new password: the one the item's password was made with, else 24 random characters. */
export function firstRecipe(item: Item, given?: GeneratorOptions): GeneratorOptions {
  if (given) return given;
  const saved = fieldByPurpose(item, "PASSWORD")?.recipe;
  return saved && saved.mode !== "pin" ? saved : { ...DEFAULT_GENERATOR, length: 24 };
}

export function credentialsOf(item: Item): Credentials {
  const otpField = getOtpField(item);
  return {
    username: getUsername(item),
    password: getPassword(item),
    otp: async () => {
      const p = otpField ? parseOtp(otpField.value) : null;
      return p ? (await totp(p)).code : null;
    },
  };
}

/**
 * The model's key: the first of its variables that is set. A value that is an opw:// reference is read from the vault
 * (so the key can live there too).
 */
export async function modelKey(spec: ModelSpec, env: NodeJS.ProcessEnv, resolve?: (ref: string) => Promise<string>): Promise<string | null> {
  for (const name of KEY_VARIABLES[spec.provider]) {
    const v = env[name]?.trim();
    if (!v) continue;
    if (v.startsWith("opw://")) {
      if (!resolve) throw new Error(`${name} is an opw:// reference, which can't be read here.`);
      return (await resolve(v)).trim();
    }
    return v;
  }
  return null;
}

export async function providerFor(spec: ModelSpec | null, env: NodeJS.ProcessEnv, resolve?: (ref: string) => Promise<string>): Promise<ModelProvider | null> {
  if (!spec) return null;
  return makeProvider(spec, await modelKey(spec, env, resolve));
}
