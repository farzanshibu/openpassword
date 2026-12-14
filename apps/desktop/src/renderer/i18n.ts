/**
 * Translation for the app's local pages. The main process passes the language as ?lang= (absent: English, as
 * written in the HTML). Import this first: it translates the page's text before the page's script runs.
 */
import { isLocale, setLocale, t, type Vars } from "@openpassword/core/i18n/index";
import { loadCatalogs } from "../shared/catalogs.ts";

const ATTRIBUTES = ["placeholder", "title", "aria-label"];

/** every text and label written in the HTML; elements marked data-i18n-skip are built with rich() instead */
function translatePage() {
  document.title = t(document.title);
  const walk = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT | NodeFilter.SHOW_ELEMENT, {
    acceptNode: (n) => (n instanceof Element && (n.matches("script, svg, [data-i18n-skip]")) ? NodeFilter.FILTER_REJECT : NodeFilter.FILTER_ACCEPT),
  });
  for (let n = walk.nextNode(); n; n = walk.nextNode()) {
    if (n instanceof Element) {
      for (const name of ATTRIBUTES) {
        const value = n.getAttribute(name);
        if (value) n.setAttribute(name, t(value));
      }
    } else {
      const raw = n.nodeValue ?? "";
      const text = raw.replace(/\s+/g, " ").trim();
      if (!text) continue;
      const translated = t(text);
      if (translated !== text) n.nodeValue = raw.replace(raw.trim(), () => translated);
    }
  }
}

/** A translated sentence with elements in it: each {name} of the template is replaced by parts.name. */
export function rich(target: Element, template: string, parts: Record<string, Node>, vars?: Vars) {
  target.replaceChildren(
    ...template.split(/(\{\w+\})/).map((piece) => {
      const name = /^\{(\w+)\}$/.exec(piece)?.[1];
      if (name && Object.hasOwn(parts, name)) return parts[name];
      return name && vars && Object.hasOwn(vars, name) ? String(vars[name]) : piece;
    }),
  );
}

const lang = new URLSearchParams(location.search).get("lang");
loadCatalogs();
if (isLocale(lang)) {
  setLocale(lang);
  document.documentElement.lang = lang;
  translatePage();
}
