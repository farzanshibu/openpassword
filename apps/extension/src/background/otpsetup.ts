/**
 * Saving a one-time-password setup captured from a page (content/index.ts) into a login for the same site.
 * The page only sends the key; which login it goes to is checked here against the page's own address.
 */
import { getOtpField, getUsername, newId, parseOtp } from "@openpassword/core";
import { t } from "@openpassword/core/i18n/index";
import { ExtError } from "../shared/messages.ts";
import { loginsFor, senderUrl } from "./autofill.ts";
import { phase } from "./session.ts";

export function otpItems(sender: chrome.runtime.MessageSender) {
  const url = senderUrl(sender);
  if (phase() !== "unlocked" || !url) return { items: [] };
  return { items: loginsFor(url).filter(({ acc, item }) => acc.canEdit(item)).map(({ acc, item: i }) => ({ id: i.id, accountId: acc.id, title: i.title, username: getUsername(i), hasOtp: !!getOtpField(i) })) };
}

export async function otpSave(sender: chrome.runtime.MessageSender, itemId: string, value: string, accountId?: string): Promise<{ title: string }> {
  if (phase() !== "unlocked") throw new ExtError(t("OpenPassword is locked."), "locked");
  const held = loginsFor(senderUrl(sender)).find(({ acc, item }) => item.id === itemId && (!accountId || acc.id === accountId));
  if (!held || !held.acc.canEdit(held.item)) throw new ExtError(t("This login isn't saved for this website."));
  if (!parseOtp(value)) throw new ExtError(t("That isn't a valid one-time password key."));
  const saved = await held.acc.updateItem(itemId, (cur) => {
    const next = structuredClone(cur);
    const existing = next.sections.flatMap((s) => s.fields).find((f) => f.type === "otp");
    if (existing) existing.value = value;
    else next.sections[0].fields.push({ id: newId(), type: "otp", label: "one-time password", value });
    return next;
  });
  return { title: saved.title };
}
