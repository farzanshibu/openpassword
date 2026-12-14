/** Filling SSH public keys on the code hosts' key pages (shared/sshpages.ts). Private keys never leave this worker. */
import { ExtError } from "../shared/messages.ts";
import { sshKeyPage } from "../shared/sshpages.ts";
import { publicKeyOf } from "../shared/sshpublic.ts";
import { senderUrl } from "./autofill.ts";
import { S, markUsed, reportUsage } from "./session.ts";
import { t } from "@openpassword/core/i18n/index";

/** Only the top frame of a key page: checked against the URL the browser reports, not what the script says. */
function checkPage(sender: chrome.runtime.MessageSender) {
  if (sender.frameId !== 0 || !sshKeyPage(senderUrl(sender))) throw new ExtError(t("OpenPassword doesn't fill SSH keys on this page."), "mismatch");
}

export async function sshKeyChoices(sender: chrome.runtime.MessageSender): Promise<{ keys: { itemId: string; title: string; keyType: string; fingerprint: string }[] }> {
  checkPage(sender);
  const keys = [];
  for (const item of Object.values(S.items)) {
    const k = await publicKeyOf(item);
    if (k) keys.push({ itemId: item.id, title: item.title || k.keyType, keyType: k.keyType, fingerprint: k.fingerprint });
  }
  return { keys: keys.sort((a, b) => a.title.localeCompare(b.title)) };
}

export async function sshPublicKey(sender: chrome.runtime.MessageSender, itemId: string): Promise<{ publicKey: string }> {
  checkPage(sender);
  const item = S.items[itemId];
  const k = item ? await publicKeyOf(item) : null;
  if (!k) throw new ExtError(t("That item no longer exists."));
  await markUsed(itemId);
  reportUsage(itemId, "fill", "other");
  return { publicKey: k.publicKey };
}
