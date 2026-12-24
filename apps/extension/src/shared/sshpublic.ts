/** An SSH Key item's public half — all that ever leaves the background for a page. */
import { inspectSshKey, type Item, type SshKeyInfo } from "@openpassword/core";

/** null: not a usable SSH Key item (another category, deleted, archived, or a format without a readable public key). */
export async function publicKeyOf(item: Item): Promise<Pick<SshKeyInfo, "keyType" | "publicKey" | "fingerprint"> | null> {
  if (item.category !== "SSH_KEY" || item.trashedAt || item.archivedAt || item.template) return null;
  const field = item.sections.flatMap((s) => s.fields).find((f) => f.type === "sshKey" && f.value);
  const info = field ? await inspectSshKey(field.value).catch(() => null) : null;
  return info?.publicKey ? { keyType: info.keyType, publicKey: info.publicKey, fingerprint: info.fingerprint } : null;
}
