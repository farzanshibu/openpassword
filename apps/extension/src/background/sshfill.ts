/** Filling SSH public keys on the code hosts' key pages (shared/sshpages.ts). Private keys never leave this worker. */
import { ExtError } from "../shared/messages.ts";
import { sshKeyPage } from "../shared/sshpages.ts";
import { publicKeyOf } from "../shared/sshpublic.ts";
import { senderUrl } from "./autofill.ts";
import { findItem, heldItems } from "./session.ts";
import { t } from "@openpassword/core/i18n/index";

/** Only the top frame of a key page: checked against the URL the browser reports, not what the script says. */
function checkPage(sender: chrome.runtime.MessageSender) {
  if (sender.frameId !== 0 || !sshKeyPage(senderUrl(sender))) throw new ExtError(t("OpenPassword doesn't fill SSH keys on this page."), "mismatch");
}

export async function sshKeyChoices(sender: chrome.runtime.MessageSender): Promise<{ keys: { itemId: string; accountId: string; title: string; keyType: string; fingerprint: string }[] }> {
  checkPage(sender);
  const keys = [];
  for (const { acc, item } of heldItems()) {
    const k = await publicKeyOf(item);
    if (k) keys.push({ itemId: item.id, accountId: acc.id, title: item.title || k.keyType, keyType: k.keyType, fingerprint: k.fingerprint });
  }
  return { keys: keys.sort((a, b) => a.title.localeCompare(b.title)) };
}

export async function sshPublicKey(sender: chrome.runtime.MessageSender, itemId: string, accountId?: string): Promise<{ publicKey: string }> {
  checkPage(sender);
  const held = findItem(itemId, accountId);
  const k = held ? await publicKeyOf(held.item) : null;
  if (!held || !k) throw new ExtError(t("That item no longer exists."));
  await held.acc.markUsed(itemId);
  held.acc.reportUsage(itemId, "fill", "other");
  return { publicKey: k.publicKey };
}
