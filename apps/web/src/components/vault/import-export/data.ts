"use client";
/** Glue between the import/export code in @openpassword/core and this app's vault store. */
import { exportFileRefs, vaultCan, type ExportData, type ExportVault, type FileRef, type ImportSink, type Item } from "@openpassword/core";
import { createVault, downloadAttachment, saveItem, uploadAttachment, useVault } from "@/lib/vault";

/** Saves imported things through the same code paths as the rest of the app (end-to-end encrypted). */
export const vaultSink: ImportSink = {
  createVault: (attrs) => createVault(attrs, "shared"),
  uploadFile: (vaultId, f) => uploadAttachment(vaultId, new File([f.data], f.name, { type: f.mime })),
  saveItem: async (item) => {
    await saveItem(item, { import: true }); // needs Import items in the vault (checked by the server)
  },
};

/** Vaults I can import into (vault permission Import items). */
export const editableVaults = () => useVault.getState().vaults.filter((v) => vaultCan(v, "import_items"));

/** Vaults I can export from (vault permission Export items, honoured by the apps). */
const exportable = () => new Set(useVault.getState().vaults.filter((v) => vaultCan(v, "export_items")).map((v) => v.id));

export function itemsInScope(scope: string): Item[] {
  const ok = exportable();
  return Object.values(useVault.getState().items).filter((i) => !i.trashedAt && ok.has(i.vaultId) && (scope === "all" || i.vaultId === scope));
}

export function vaultsInScope(scope: string): ExportVault[] {
  return useVault
    .getState()
    .vaults.filter((v) => vaultCan(v, "export_items") && (scope === "all" || v.id === scope))
    .map(({ id, name, description, icon, color, type }) => ({ id, name, description, icon, color, type }));
}

/**
 * Everything for a full export: items (with history), their vaults, and every attachment they reference
 * (downloaded and decrypted here). Attachments that can't be downloaded are reported, not fatal.
 */
export async function gatherExport(scope: string, onProgress?: (done: number, total: number) => void): Promise<{ data: ExportData; missing: string[] }> {
  const items = itemsInScope(scope);
  const me = useVault.getState().me;
  const vaultOf = new Map<string, string>();
  for (const i of items) {
    for (const ref of exportFileRefs([i])) if (!vaultOf.has(ref.fileId)) vaultOf.set(ref.fileId, i.vaultId);
  }
  const refs = exportFileRefs(items);
  const files = new Map<string, { ref: FileRef; data: Uint8Array<ArrayBuffer> }>();
  const missing: string[] = [];
  let done = 0;
  onProgress?.(0, refs.length);
  for (const ref of refs) {
    try {
      const blob = await downloadAttachment(vaultOf.get(ref.fileId)!, ref);
      files.set(ref.fileId, { ref, data: new Uint8Array(await blob.arrayBuffer()) });
    } catch {
      missing.push(ref.name);
    }
    onProgress?.(++done, refs.length);
  }
  return { data: { account: me ? { name: me.name, email: me.email } : undefined, vaults: vaultsInScope(scope), items, files }, missing };
}

export function saveBytes(data: Uint8Array<ArrayBuffer> | string, name: string, mime: string) {
  const blob = new Blob([data], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = name;
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 10_000);
}

export const stamp = () => new Date().toISOString().slice(0, 10);
