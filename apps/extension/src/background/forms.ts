/**
 * Credit cards and identities (addresses): what the inline menu and popup list, filling them into the
 * frames the frame policy allows (src/shared/frames.ts), and "Save card?" / "Update address?" prompts.
 *
 * Card data only ever goes to frames chosen by `formFillTargets`: the top-level page, plus frames whose
 * origin is the origin of the frame the person picked the card in (inline menu) or had focused (popup,
 * keyboard shortcut) — so a payment provider's iframes get it only after the person used them. Never to
 * opaque-origin frames, and cards never to pages that aren't secure contexts.
 */
import { cardLast4, detectCardType, newId, newItem, withHistory, type Item } from "@openpassword/core";
import { fullName, type CardData, type FormKind, type IdentityData } from "../shared/formfields.ts";
import {
  applyCard,
  applyIdentity,
  cardChanges,
  cardFromItem,
  cardSubtitle,
  cardTypeName,
  identityChanges,
  identityFromItem,
  identitySubtitle,
  isCard,
  isIdentity,
  sameAddress,
  sameCardNumber,
} from "../shared/formitems.ts";
import { formFillTargets } from "../shared/frames.ts";
import { displayHost, parseUrl } from "../shared/match.ts";
import { ExtError, type FormFillData, type FormItemSummary, type FormsFound, type PromptInfo } from "../shared/messages.ts";
import { isAppOrigin, noSaveVault, onSavePrompt, queuePrompt, restorePrompts, sendToFrame, tabFrames, type PendingPrompt } from "./autofill.ts";
import { S, canEdit, createItem, markUsed, neverSaveHosts, phase, prefs, reportUsage, saveVault, updateItem } from "./session.ts";
import { t } from "@openpassword/core/i18n/index";

function ranked(kind: FormKind): Item[] {
  const test = kind === "card" ? isCard : isIdentity;
  return Object.values(S.items)
    .filter(test)
    .sort((a, b) => (S.lastUsed[b.id] ?? 0) - (S.lastUsed[a.id] ?? 0) || b.updatedAt - a.updatedAt || a.title.localeCompare(b.title));
}

export const formCounts = () => (phase() === "unlocked" ? { cards: ranked("card").length, identities: ranked("identity").length } : { cards: 0, identities: 0 });

/** cards / identities for the inline menu and popup, most recently used first (no numbers or CVCs) */
export async function formItems(kind: FormKind): Promise<FormItemSummary[]> {
  if (phase() !== "unlocked") return [];
  await prefs(); // usage ranking
  return ranked(kind).map((i) => ({ id: i.id, kind, title: i.title || (kind === "card" ? t("Credit card") : t("Identity")), subtitle: kind === "card" ? cardSubtitle(i) : identitySubtitle(i) }));
}

export function formDataFor(item: Item): FormFillData {
  if (item.category === "CREDIT_CARD") return { kind: "card", card: cardFromItem(item) };
  if (item.category === "IDENTITY") return { kind: "identity", identity: identityFromItem(item) };
  throw new ExtError(t("Only credit cards and identities can be filled into forms."));
}

/**
 * Fills a card or identity into the tab. `chosenFrameId` is the frame the person picked it in (from the
 * browser's MessageSender, never from the page); null for the popup and the keyboard shortcut, where the
 * focused frame counts as the choice.
 */
export async function fillFormInTab(tabId: number, itemId: string, chosenFrameId: number | null): Promise<number> {
  if (phase() !== "unlocked") throw new ExtError(t("OpenPassword is locked."), "locked");
  const item = S.items[itemId];
  if (!item || !(isCard(item) || isIdentity(item))) throw new ExtError(t("That item no longer exists."));
  const data = formDataFor(item);
  const frames = await tabFrames(tabId);
  const plan = formFillTargets(frames, data.kind, chosenFrameId);
  if (!plan.ok) throw new ExtError(plan.error, "refused");
  let filled = 0;
  for (const f of plan.targets) {
    const r = await sendToFrame(tabId, f, { type: "bg:fillForm", data, origin: f.origin, chosen: f.frameId === plan.chosen.frameId });
    filled += r?.filled ?? 0;
  }
  if (filled) {
    await markUsed(item.id);
    reportUsage(item.id, "fill", data.kind === "card" ? "card" : "other");
  }
  return filled;
}

/** which kinds of forms the page in a tab has (any frame) */
export async function formsInTab(tabId: number): Promise<FormsFound> {
  const found: FormsFound = { card: false, identity: false };
  let frames;
  try {
    frames = await tabFrames(tabId);
  } catch {
    return found; // a page OpenPassword can't access
  }
  for (const f of frames) {
    const r = await sendToFrame<FormsFound>(tabId, f, { type: "bg:detectForms" });
    found.card ||= !!r?.card;
    found.identity ||= !!r?.identity;
  }
  return found;
}

// ───────────────────────────── save / update prompts ─────────────────────────────

const mask = (n: string) => `•••• ${cardLast4(n)}`;

function cardRows(c: CardData, changes?: string[]): { label: string; value: string }[] {
  const rows = [
    { label: t("number"), value: `${cardTypeName(c.type) || detectCardType(c.number) || ""} ${mask(c.number)}`.trim() },
    c.expMonth && c.expYear ? { label: t("expires"), value: `${c.expMonth}/${c.expYear}` } : null,
    c.name ? { label: t("name"), value: c.name } : null,
    changes?.length ? { label: t("changes"), value: changes.map((c) => t(c)).join(", ") } : null,
  ];
  return rows.filter((r): r is { label: string; value: string } => !!r);
}

function identityRows(d: IdentityData, changes?: string[]): { label: string; value: string }[] {
  const place = [d.street.replace(/\n/g, ", "), [d.postcode, d.city].filter(Boolean).join(" "), d.region, d.country].filter(Boolean).join(", ");
  const rows = [
    fullName(d) ? { label: t("name"), value: fullName(d) } : null,
    { label: t("address"), value: place },
    d.email ? { label: t("email"), value: d.email } : null,
    d.phone ? { label: t("phone"), value: d.phone } : null,
    changes?.length ? { label: t("changes"), value: changes.map((c) => t(c)).join(", ") } : null,
  ];
  return rows.filter((r): r is { label: string; value: string } => !!r);
}

/**
 * A form with a card and/or an address was submitted in some frame of a tab. Offers to save new ones and to
 * update a saved one that differs. The site is the top-level page (a payment iframe belongs to many shops).
 */
export async function capturedForm(sender: chrome.runtime.MessageSender, c: { card: CardData | null; identity: IdentityData | null }): Promise<PromptInfo | null> {
  await restorePrompts();
  const tabId = sender.tab?.id;
  const top = parseUrl(sender.tab?.url ?? "");
  if (tabId == null || !top || !/^https?:$/.test(top.protocol) || isAppOrigin(top.origin)) return null;
  if (!S.settings.offerToSaveForms || phase() !== "unlocked") return null;
  const host = displayHost(top.href);
  let shown: PromptInfo | null = null;
  const base = { tabId, origin: top.origin, url: top.href, host, username: "", password: "", createdAt: Date.now() };

  if (c.card && !(await neverSaveHosts("card")).includes(host)) {
    const card = c.card;
    const same = ranked("card").filter((i) => sameCardNumber(i, card.number));
    // updates only to cards I may edit; new cards only when some vault lets me create items
    const target = same.find((i) => canEdit(i) && cardChanges(i, card).length);
    if ((!same.length && saveVault()) || target) {
      const changes = target ? cardChanges(target, card) : undefined;
      const p: PendingPrompt = { ...base, id: newId(), type: "card", kind: target ? "update" : "save", itemTitle: target?.title ?? null, itemId: target?.id ?? null, card, rows: cardRows(card, changes) };
      shown = await queuePrompt(p, sender.frameId);
    }
  }
  if (c.identity && !(await neverSaveHosts("identity")).includes(host)) {
    const id = c.identity;
    const same = ranked("identity").filter((i) => sameAddress(i, id));
    const target = same.find((i) => canEdit(i) && identityChanges(i, id).length);
    if ((!same.length && saveVault()) || target) {
      const changes = target ? identityChanges(target, id) : undefined;
      const p: PendingPrompt = { ...base, id: newId(), type: "identity", kind: target ? "update" : "save", itemTitle: target?.title ?? null, itemId: target?.id ?? null, identity: id, rows: identityRows(id, changes) };
      shown = await queuePrompt(p, sender.frameId);
    }
  }
  return shown;
}

onSavePrompt(["card", "identity"], async (p) => {
  const userId = S.config.userId ?? undefined;
  if (p.kind === "update" && p.itemId && S.items[p.itemId]) {
    const saved = await updateItem(p.itemId, (cur) => {
      const next = structuredClone(cur);
      if (p.card) applyCard(next, p.card);
      if (p.identity) applyIdentity(next, p.identity);
      return withHistory(cur, next, userId);
    });
    return { title: saved.title };
  }
  const vault = saveVault();
  if (!vault) throw noSaveVault();
  const item = newItem(p.card ? "CREDIT_CARD" : "IDENTITY", vault.id, userId);
  if (p.card) applyCard(item, p.card);
  if (p.identity) applyIdentity(item, p.identity);
  const saved = await createItem(item);
  return { title: saved.title };
});
