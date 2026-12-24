/** Finds a newly made API key on a vendor's own key page; what counts is decided in shared/apikeys.ts. */
import { apiVendor, isAwsKeyId, isKeyOf, keysShown, type ApiKeyFound, type Shown } from "../shared/apikeys.ts";
import { isVisible } from "./fields.ts";

const COPY_RE = /\bcop(?:y|ied)\b|clipboard|kopier|copi(?:er|ar|a\b)|コピー|复制|複製/i;
const nameOf = (el: Element) => `${el.getAttribute("aria-label") ?? ""} ${el.getAttribute("title") ?? ""} ${el.getAttribute("data-testid") ?? ""} ${typeof el.className === "string" ? el.className : ""} ${(el.textContent ?? "").slice(0, 60)}`;

/** a Copy button in the box around the element */
function copyNear(el: Element): boolean {
  let n: Element | null = el;
  for (let i = 0; n && i < 5; i++, n = n.parentElement) {
    const buttons = n.querySelectorAll("button, [role='button'], clipboard-copy, awsui-button, [data-clipboard-text], a[class*='copy' i]");
    if (buttons.length > 6) return false; // the whole page by now
    for (const b of buttons) if (b.localName === "clipboard-copy" || b.hasAttribute("data-clipboard-text") || COPY_RE.test(nameOf(b))) return true;
  }
  return false;
}

/** the text of the box around the element, small enough to be about it */
function around(el: Element): string {
  let best = "";
  let n: Element | null = el.parentElement;
  for (let i = 0; n && i < 6; i++, n = n.parentElement) {
    const text = n.textContent ?? "";
    if (text.length > 700) break;
    best = text;
  }
  return best.replace(/\s+/g, " ");
}

export function apiKeysOnPage(): ApiKeyFound[] {
  const vendor = apiVendor(location.href);
  if (!vendor || !document.body) return [];
  const looksRight = (s: string) => s.length >= 20 && s.length <= 420 && (isKeyOf(vendor, s) || (vendor.id === "aws" && isAwsKeyId(s)));
  const shown: Shown[] = [];
  const add = (el: HTMLElement, text: string, where: Shown["in"]) => {
    if (isVisible(el)) shown.push({ text, in: where, copy: copyNear(el), around: around(el) });
  };
  // (never a field someone may be typing in, nor one that shows dots)
  for (const f of document.querySelectorAll<HTMLInputElement | HTMLTextAreaElement>("input, textarea")) {
    if (f instanceof HTMLInputElement && f.type !== "text") continue;
    if (f.readOnly || f.disabled) if (looksRight(f.value.trim())) add(f, f.value, "readonly");
  }
  const walk = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
  for (let i = 0; i < 30_000 && walk.nextNode(); i++) {
    const text = walk.currentNode.nodeValue!.trim();
    const el = walk.currentNode.parentElement;
    if (!el || !looksRight(text) || el.closest("script, style, textarea, [contenteditable='']:not([contenteditable='false']), [contenteditable='true']")) continue;
    // the key by itself, not a piece of a longer text
    if ((el.textContent ?? "").trim() === text) add(el, text, el.closest("code, pre, kbd, samp") ? "code" : "text");
  }
  if (!shown.length) return [];
  return keysShown(vendor, shown, (document.body.innerText ?? "").slice(0, 30_000));
}
