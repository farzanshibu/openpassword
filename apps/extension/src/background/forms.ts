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
import { declined, isAppOrigin, noSaveVault, onSavePrompt, promptAccount, queuePrompt, ranking, restorePrompts, sendToFrame, tabFrames, type PendingPrompt } from "./autofill.ts";
import { S, findItem, heldItems, lastUsedAll, phase, saveTarget, type Held } from "./session.ts";
import { ask, askBefore } from "./uiframes.ts";
import { t } from "@openpassword/core/i18n/index";

function ranked(kind: FormKind): Held[] {
  const test = kind === "card" ? isCard : isIdentity;
  const used = lastUsedAll();
  return heldItems()
    .filter((h) => test(h.item))
    .sort(({ item: a }, { item: b }) => (used[b.id] ?? 0) - (used[a.id] ?? 0) || b.updatedAt - a.updatedAt || a.title.localeCompare(b.title));
}

export const formCounts = () => (phase() === "unlocked" ? { cards: ranked("card").length, identities: ranked("identity").length } : { cards: 0, identities: 0 });

/** cards / identities for the inline menu and popup, most recently used first (no numbers or CVCs) */
export async function formItems(kind: FormKind): Promise<FormItemSummary[]> {
  if (phase() !== "unlocked") return [];
  await ranking();
  return ranked(kind).map(({ acc, item: i }) => ({ id: i.id, accountId: acc.id, kind, title: i.title || (kind === "card" ? t("Credit card") : t("Identity")), subtitle: kind === "card" ? cardSubtitle(i) : identitySubtitle(i) }));
}

export function formDataFor(item: Item): FormFillData {
  if (item.category === "CREDIT_CARD") return { kind: "card", card: cardFromItem(item) };
  if (item.category === "IDENTITY") return { kind: "identity", identity: identityFromItem(item) };
  throw new ExtError(t("Only credit cards and identities can be filled into forms."));
}

/**
 * Fills a card or identity into the tab. `chosenFrameId` is the frame the person picked it in (from the
 * browser's MessageSender, never from the page); null for the popup and the keyboard shortcut, where the
 * focused frame counts as the choice. `confirm`: ask first when Settings say so (not for the popup's own Fill).
 */
export async function fillFormInTab(tabId: number, itemId: string, chosenFrameId: number | null, opts: { accountId?: string; confirm?: boolean } = {}): Promise<number> {
  if (phase() !== "unlocked") throw new ExtError(t("OpenPassword is locked."), "locked");
  const held = findItem(itemId, opts.accountId);
  if (!held || !(isCard(held.item) || isIdentity(held.item))) throw new ExtError(t("That item no longer exists."));
  const { acc, item } = held;
  const data = formDataFor(item);
  let plan = formFillTargets(await tabFrames(tabId), data.kind, chosenFrameId);
  if (!plan.ok) throw new ExtError(plan.error, "refused");
  if (opts.confirm && askBefore(data.kind)) {
    const origins = [...new Set(plan.targets.map((f) => f.origin))];
    const host = displayHost((await chrome.tabs.get(tabId)).url ?? "");
    const view = { kind: data.kind, title: item.title, subtitle: data.kind === "card" ? cardSubtitle(item) : identitySubtitle(item), host, origins, why: "setting" as const };
    if (!(await ask(tabId, view, [acc.id])).ok || !acc.ring) throw declined();
    // the page may have changed meanwhile: only the frames there now, and only origins the window named
    plan = formFillTargets(await tabFrames(tabId), data.kind, chosenFrameId);
    if (!plan.ok) throw new ExtError(plan.error, "refused");
    plan.targets = plan.targets.filter((f) => origins.includes(f.origin));
  }
  let filled = 0;
  for (const f of plan.targets) {
    const r = await sendToFrame(tabId, f, { type: "bg:fillForm", data, origin: f.origin, chosen: f.frameId === plan.chosen.frameId });
    filled += r?.filled ?? 0;
  }
  if (filled) {
    await acc.markUsed(item.id);
    acc.reportUsage(item.id, "fill", data.kind === "card" ? "card" : "other");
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

  if (c.card) {
    const card = c.card;
    const same = ranked("card").filter((h) => sameCardNumber(h.item, card.number));
    // updates only to cards I may edit; new cards only when some vault lets me create items
    const target = same.find(({ acc, item }) => acc.canEdit(item) && cardChanges(item, card).length);
    const acc = target?.acc ?? (same.length ? null : saveTarget()?.acc);
    if (acc && !(await acc.neverSaveHosts("card")).includes(host)) {
      const changes = target ? cardChanges(target.item, card) : undefined;
      const p: PendingPrompt = { ...base, ...promptAccount(acc), id: newId(), type: "card", kind: target ? "update" : "save", itemTitle: target?.item.title ?? null, itemId: target?.item.id ?? null, card, rows: cardRows(card, changes) };
      shown = await queuePrompt(p, sender.frameId);
    }
  }
  if (c.identity) {
    const id = c.identity;
    const same = ranked("identity").filter((h) => sameAddress(h.item, id));
    const target = same.find(({ acc, item }) => acc.canEdit(item) && identityChanges(item, id).length);
    const acc = target?.acc ?? (same.length ? null : saveTarget()?.acc);
    if (acc && !(await acc.neverSaveHosts("identity")).includes(host)) {
      const changes = target ? identityChanges(target.item, id) : undefined;
      const p: PendingPrompt = { ...base, ...promptAccount(acc), id: newId(), type: "identity", kind: target ? "update" : "save", itemTitle: target?.item.title ?? null, itemId: target?.item.id ?? null, identity: id, rows: identityRows(id, changes) };
      shown = await queuePrompt(p, sender.frameId);
    }
  }
  return shown;
}

onSavePrompt(["card", "identity"], async (p, acc) => {
  const userId = acc.config.userId ?? undefined;
  if (p.kind === "update" && p.itemId && acc.items[p.itemId]) {
    const saved = await acc.updateItem(p.itemId, (cur) => {
      const next = structuredClone(cur);
      if (p.card) applyCard(next, p.card);
      if (p.identity) applyIdentity(next, p.identity);
      return withHistory(cur, next, userId);
    });
    return { title: saved.title };
  }
  const vault = acc.saveVault();
  if (!vault) throw noSaveVault();
  const item = newItem(p.card ? "CREDIT_CARD" : "IDENTITY", vault.id, userId);
  if (p.card) applyCard(item, p.card);
  if (p.identity) applyIdentity(item, p.identity);
  const saved = await acc.createItem(item);
  return { title: saved.title };
});
