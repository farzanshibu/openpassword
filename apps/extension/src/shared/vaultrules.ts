/**
 * Vault permissions and account-state rules the background applies (docs/vault-permissions.md), free of extension
 * APIs so they're unit-tested (vaultrules.test.ts).
 */
import { isConcealedField, vaultCan, type Field, type Item, type Vault } from "@openpassword/core";
import { HIDDEN_VALUE } from "./messages.ts";

type VaultLike = Pick<Vault, "id"> & { type: string } & { permissions?: number | null; permission?: Vault["permission"] | null };

/**
 * Where new items go (logins, cards, addresses, passkeys, sign-in methods): the first vault where I can create
 * items — Personal first, as synced vaults are sorted. Null when there's none: a guest's only vault, or vaults
 * shared view-only. Guests have no Personal vault at all. `preferred` (Settings → Default vault) comes first while
 * it's there and takes new items.
 */
export function saveVaultOf<V extends VaultLike>(vaults: readonly V[], preferred?: string | null): V | null {
  const can = vaults.filter((v) => vaultCan(v, "create_items"));
  return can.find((v) => v.id === preferred) ?? can[0] ?? null;
}

/**
 * The vault whose key encrypts the extension's private preferences (usage ranking, "never save" sites): Personal,
 * else the first one — a guest has no Personal vault, and reading them needs nothing beyond View items.
 */
export function prefsVaultOf<V extends VaultLike>(vaults: readonly V[]): V | null {
  return vaults.find((v) => v.type === "personal") ?? vaults[0] ?? null;
}

/** Saving changes to an existing item needs Edit items in its vault. */
export const canEditIn = (vaults: readonly VaultLike[], item: Pick<Item, "vaultId">): boolean =>
  vaultCan(
    vaults.find((v) => v.id === item.vaultId),
    "edit_items",
  );

/**
 * An item as the popup gets it: no history (it doesn't show it), no passkey private keys (it never signs), and
 * without "View and copy passwords" (`reveal` false) no concealed values either — passwords, card numbers,
 * one-time password secrets and SSH keys become HIDDEN_VALUE. Filling them still works: the background fills.
 */
export function popupItem(i: Item, reveal: boolean): Item {
  const field = (f: Field): Field => {
    let out = f;
    if (!reveal && isConcealedField(f)) out = { ...out, value: f.value ? HIDDEN_VALUE : "" };
    if (out.passkey) {
      const { hmac: _hmac, ...passkey } = out.passkey; // the PRF secrets are as secret as the key
      out = { ...out, passkey: { ...passkey, privateKeyJwk: {} } };
    }
    return out;
  };
  return { ...i, history: [], sections: i.sections.map((s) => ({ ...s, fields: s.fields.map(field) })) };
}

/** Vaults this device had (vaults or keys) that a sync response no longer lists: hidden by Travel Mode, or access removed. */
export function goneVaultIds(had: Iterable<string>, now: readonly { id: string }[]): string[] {
  const keep = new Set(now.map((v) => v.id));
  return [...new Set(had)].filter((id) => !keep.has(id));
}

/** reasons for ending a session after which the device must forget the account's details (SessionEndReason) */
const FORGET_REASONS = new Set(["secret_key_changed", "recovered", "device_removed"]);

/**
 * A 401 from the server: does it mean this device's details are out of date (the Secret Key was replaced, the
 * account was recovered) or the device was removed, so the offline copy, the session and the stored Secret Key must
 * go and the person signs in again with the new details? Sessions the server ends on purpose come as
 * `session_revoked` with `reason` and `wipe`.
 */
export function revokedForgets(e: { code?: string; data?: unknown }): boolean {
  if (e.code !== "session_revoked") return false;
  const d = (e.data ?? {}) as { reason?: unknown; wipe?: unknown };
  return d.wipe === true || FORGET_REASONS.has(String(d.reason));
}
