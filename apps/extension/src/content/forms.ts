/**
 * Card and address forms in the page: turns elements into `FieldDesc`s for the classifier
 * (src/shared/formfields.ts), fills values (native setters + input/change events so frameworks notice),
 * and reads what was typed when a form is submitted.
 */
import {
  CARD_PARTS,
  cardValue,
  classifyFields,
  extractCard,
  extractIdentity,
  formSummary,
  identityValue,
  kindOf,
  numberGroups,
  splitNumber,
  type CardData,
  type CardPart,
  type FieldDesc,
  type FillValue,
  type FormKind,
  type FormPart,
  type IdentityData,
  type IdentityPart,
} from "../shared/formfields.ts";
import type { FormFillData } from "../shared/messages.ts";
import { ignored, isVisible } from "./fields.ts";

export type Control = HTMLInputElement | HTMLSelectElement | HTMLTextAreaElement;

const isControl = (el: unknown): el is Control => el instanceof HTMLInputElement || el instanceof HTMLSelectElement || el instanceof HTMLTextAreaElement;

const clean = (s: string | null | undefined) => (s ?? "").replace(/\s+/g, " ").trim();

/** label text: <label for>, a wrapping <label>, aria-labelledby, else short text right before the field */
function labelOf(el: Control): string {
  const parts: string[] = [];
  for (const l of Array.from(el.labels ?? [])) parts.push(clean(l.textContent));
  const by = el.getAttribute("aria-labelledby");
  if (by) for (const id of by.split(/\s+/)) parts.push(clean((el.getRootNode() as Document | ShadowRoot).getElementById?.(id)?.textContent));
  if (!parts.some(Boolean)) {
    // <div><span>Card number</span><input></div> and similar
    let n: Element | null = el;
    for (let depth = 0; n && depth < 3 && !parts.some(Boolean); depth++, n = n.parentElement) {
      let sib = n.previousElementSibling;
      for (let k = 0; sib && k < 2; k++, sib = sib.previousElementSibling) {
        if (sib.querySelector("input, select, textarea")) break;
        const t = clean(sib.textContent);
        if (t && t.length <= 60) {
          parts.push(t);
          break;
        }
      }
    }
  }
  return parts.filter(Boolean).join(" ").slice(0, 200);
}

export function describe(el: Control): FieldDesc {
  const tag = el instanceof HTMLSelectElement ? "select" : el instanceof HTMLTextAreaElement ? "textarea" : "input";
  const sel = el instanceof HTMLSelectElement ? el : null;
  return {
    tag,
    type: el instanceof HTMLInputElement ? (el.type || "text").toLowerCase() : tag === "select" ? "select-one" : "textarea",
    name: el.getAttribute("name") ?? "",
    id: el.id ?? "",
    autocomplete: el.getAttribute("autocomplete") ?? "",
    placeholder: el.getAttribute("placeholder") ?? "",
    ariaLabel: el.getAttribute("aria-label") ?? "",
    title: el.getAttribute("title") ?? "",
    label: labelOf(el),
    maxLength: el instanceof HTMLInputElement || el instanceof HTMLTextAreaElement ? el.maxLength : -1,
    options: sel ? Array.from(sel.options, (o) => ({ value: o.value, text: clean(o.text) })) : [],
    value: el.value,
    selectedText: sel ? clean(sel.selectedOptions[0]?.text) : undefined,
  };
}

const usable = (el: Control) => !el.disabled && !(el instanceof HTMLInputElement && el.readOnly) && !(el instanceof HTMLTextAreaElement && el.readOnly) && isVisible(el) && !ignored(el);

export interface Scanned {
  els: Control[];
  descs: FieldDesc[];
  parts: (FormPart | null)[];
}

/** every usable control in a scope (document order), classified together */
export function scan(scope: ParentNode): Scanned {
  const els = Array.from(scope.querySelectorAll<Control>("input, select, textarea")).filter(usable);
  const descs = els.map(describe);
  return { els, descs, parts: classifyFields(descs) };
}

/** the form around a field: its <form>, else the nearest ancestor that holds several controls */
export function formScope(el: Element): ParentNode {
  if (isControl(el) && el.form) return el.form;
  const f = el.closest("form");
  if (f) return f;
  let n: Element | null = el.parentElement;
  let best: Element | null = null;
  for (let i = 0; n && i < 8; i++, n = n.parentElement) {
    const count = n.querySelectorAll("input, select, textarea").length;
    if (count > 1) best = n;
    if (count >= 4) break;
  }
  return best ?? (el.getRootNode() as ParentNode);
}

/** an identity field only counts when its form looks like an address / contact form, or it says so in `autocomplete` */
function identityForm(s: Scanned): boolean {
  const sum = formSummary(s.parts);
  return sum.address || sum.identity >= 3;
}

/** The card / identity part of a focused field (null when it isn't one, or its form isn't a card / address form). */
export function formFieldKind(el: Element | null): { kind: FormKind; part: FormPart } | null {
  if (!isControl(el) || !usable(el)) return null;
  if (el instanceof HTMLInputElement && el.type === "password") return null;
  const s = scan(formScope(el));
  const i = s.els.indexOf(el);
  const part = i >= 0 ? s.parts[i] : null;
  if (!part) return null;
  const kind = kindOf(part);
  if (kind === "identity" && !identityForm(s) && !/\b(shipping|billing)\b|given-name|family-name|street-address|address-line|postal-code/.test(el.getAttribute("autocomplete") ?? "")) return null;
  return { kind, part };
}

// ───────────────────────────── filling ─────────────────────────────

const inputSetter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value")!.set!;
const areaSetter = Object.getOwnPropertyDescriptor(HTMLTextAreaElement.prototype, "value")!.set!;
const selectSetter = Object.getOwnPropertyDescriptor(HTMLSelectElement.prototype, "value")!.set!;

function setControl(el: Control, v: FillValue): boolean {
  if (el instanceof HTMLSelectElement) {
    if (!("option" in v)) return false;
    const opt = el.options[v.option];
    if (!opt) return false;
    el.focus({ preventScroll: true });
    selectSetter.call(el, opt.value);
    el.dispatchEvent(new Event("input", { bubbles: true, composed: true }));
    el.dispatchEvent(new Event("change", { bubbles: true }));
    return true;
  }
  if (!("text" in v)) return false;
  const value = el instanceof HTMLInputElement && el.maxLength > 0 && v.text.length > el.maxLength && /^[\d\s]+$/.test(v.text) ? v.text.replace(/\s/g, "") : v.text;
  el.focus({ preventScroll: true });
  el.dispatchEvent(new KeyboardEvent("keydown", { bubbles: true, composed: true, key: "Unidentified" }));
  (el instanceof HTMLTextAreaElement ? areaSetter : inputSetter).call(el, value);
  el.dispatchEvent(new InputEvent("input", { bubbles: true, composed: true, inputType: "insertReplacementText", data: value }));
  el.dispatchEvent(new KeyboardEvent("keyup", { bubbles: true, composed: true, key: "Unidentified" }));
  el.dispatchEvent(new Event("change", { bubbles: true }));
  return true;
}

/** the scope to fill: around the anchor, else every form of that kind in the document */
function fillScopes(kind: FormKind, anchor: Element | null): ParentNode[] {
  if (anchor) return [formScope(anchor)];
  const forms = Array.from(document.forms).filter((f) => scan(f).parts.some((p) => p && kindOf(p) === kind));
  if (forms.length) return forms;
  return [document];
}

/** Fills a card or identity; returns the filled controls. */
export function fillForm(data: FormFillData, anchor: Element | null): Control[] {
  const filled: Control[] = [];
  const lang = document.documentElement.lang || navigator.language;
  const active = document.activeElement;
  for (const scope of fillScopes(data.kind, anchor)) {
    const s = scan(scope);
    if (data.kind === "identity" && !identityForm(s) && !anchor) continue;
    // split card-number boxes get one chunk each
    const chunks = new Map<number, string>();
    if (data.kind === "card")
      for (const g of numberGroups(s.parts)) {
        if (g.length < 2) continue;
        splitNumber(data.card.number, g.map((i) => s.descs[i].maxLength)).forEach((c, k) => chunks.set(g[k], c));
      }
    s.parts.forEach((part, i) => {
      if (!part || kindOf(part) !== data.kind) return;
      const el = s.els[i];
      const v =
        data.kind === "card"
          ? cardValue(part as CardPart, s.descs[i], data.card, chunks.get(i))
          : identityValue(part as IdentityPart, s.descs[i], data.identity, lang);
      if (v && setControl(el, v)) filled.push(el);
    });
  }
  // leave the focus where the person was
  if (active instanceof HTMLElement && active !== document.activeElement && active.isConnected) active.focus({ preventScroll: true });
  return filled;
}

/** which kinds of forms this document has (for the popup) */
export function formsHere(): { card: boolean; identity: boolean } {
  const s = scan(document);
  const sum = formSummary(s.parts);
  return { card: s.parts.some((p) => p === "cc-number" || p === "cc-csc" || p === "cc-exp"), identity: sum.address || sum.identity >= 3 };
}

// ───────────────────────────── capture ─────────────────────────────

/** what was typed into the card / address form around `from` (null when nothing worth saving) */
export function captureForm(from: Element | null): { card: CardData | null; identity: IdentityData | null } {
  const scope = from ? formScope(from) : document;
  const s = scan(scope);
  const hasCard = s.parts.some((p) => p && CARD_PARTS.has(p));
  // cards are only offered for saving from secure pages, the same pages they're filled into
  const card = hasCard && window.isSecureContext ? extractCard(s.descs, s.parts) : null;
  const identity = identityForm(s) ? extractIdentity(s.descs, s.parts) : null;
  return { card, identity };
}
