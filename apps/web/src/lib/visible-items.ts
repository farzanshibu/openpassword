"use client";
import { isTemplate, type Item } from "@openpassword/core";
import { useVault } from "@/lib/vault";

/**
 * Items the desktop app may offer: not templates, in a vault I can open and, with Travel Mode on, only vaults marked
 * safe for travel — checked here too so they disappear the moment Travel Mode turns on, before the next sync removes
 * them.
 */
export function visibleItem(it: Item | undefined): it is Item {
  if (!it || it.trashedAt || isTemplate(it)) return false;
  const { vaults, travelMode } = useVault.getState();
  const v = vaults.find((x) => x.id === it.vaultId);
  return !!v && (!travelMode || !!v.travelSafe);
}

/** Other people can change what's in it. */
export function isSharedVault(vaultId: string): boolean {
  const v = useVault.getState().vaults.find((x) => x.id === vaultId);
  return v?.type !== "personal" && (v?.memberCount ?? 1) > 1;
}
