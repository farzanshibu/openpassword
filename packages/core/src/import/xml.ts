/**
 * A tiny, non-validating XML parser for import files (KeePass 2.x XML). Handles elements, attributes, text,
 * CDATA, comments, processing instructions, a DOCTYPE without an internal subset, and the predefined and
 * numeric character entities. External entities are never resolved.
 */

export interface XmlElement {
  name: string;
  attrs: Record<string, string>;
  children: XmlElement[];
  /** concatenated text content directly inside this element */
  text: string;
}

export class XmlError extends Error {}

const ENTITIES: Record<string, string> = { lt: "<", gt: ">", amp: "&", quot: '"', apos: "'" };

export function decodeEntities(s: string): string {
  if (!s.includes("&")) return s;
  return s.replace(/&(#x[0-9a-fA-F]+|#\d+|[a-zA-Z]+);/g, (m, e: string) => {
    if (e[0] === "#") {
      const cp = e[1] === "x" || e[1] === "X" ? parseInt(e.slice(2), 16) : parseInt(e.slice(1), 10);
      return Number.isFinite(cp) && cp >= 0 && cp <= 0x10ffff ? String.fromCodePoint(cp) : m;
    }
    return ENTITIES[e] ?? m;
  });
}

export function parseXml(src: string): XmlElement {
  const s = src.replace(/^﻿/, "");
  const root: XmlElement = { name: "#document", attrs: {}, children: [], text: "" };
  const stack: XmlElement[] = [root];
  let i = 0;
  const top = () => stack[stack.length - 1];
  while (i < s.length) {
    const lt = s.indexOf("<", i);
    if (lt < 0) {
      top().text += decodeEntities(s.slice(i));
      break;
    }
    if (lt > i) top().text += decodeEntities(s.slice(i, lt));
    if (s.startsWith("<!--", lt)) {
      const end = s.indexOf("-->", lt + 4);
      if (end < 0) throw new XmlError("Unterminated comment");
      i = end + 3;
    } else if (s.startsWith("<![CDATA[", lt)) {
      const end = s.indexOf("]]>", lt + 9);
      if (end < 0) throw new XmlError("Unterminated CDATA section");
      top().text += s.slice(lt + 9, end);
      i = end + 3;
    } else if (s.startsWith("<?", lt)) {
      const end = s.indexOf("?>", lt + 2);
      if (end < 0) throw new XmlError("Unterminated processing instruction");
      i = end + 2;
    } else if (s.startsWith("<!", lt)) {
      const end = s.indexOf(">", lt + 2);
      if (end < 0 || s.slice(lt, end).includes("[")) throw new XmlError("DOCTYPE declarations with internal subsets aren't supported");
      i = end + 1;
    } else if (s[lt + 1] === "/") {
      const end = s.indexOf(">", lt);
      if (end < 0) throw new XmlError("Unterminated end tag");
      const name = s.slice(lt + 2, end).trim();
      const el = stack.pop();
      if (!el || el.name !== name || stack.length === 0) throw new XmlError(`Unexpected </${name}>`);
      i = end + 1;
    } else {
      // start tag: scan to the closing ">" outside quotes
      let j = lt + 1;
      let quote = "";
      for (; j < s.length; j++) {
        const c = s[j];
        if (quote) {
          if (c === quote) quote = "";
        } else if (c === '"' || c === "'") quote = c;
        else if (c === ">") break;
      }
      if (j >= s.length) throw new XmlError("Unterminated start tag");
      let body = s.slice(lt + 1, j);
      const selfClosing = body.endsWith("/");
      if (selfClosing) body = body.slice(0, -1);
      const m = /^([^\s/>]+)/.exec(body);
      if (!m) throw new XmlError("Bad start tag");
      const el: XmlElement = { name: m[1], attrs: {}, children: [], text: "" };
      const attrRe = /([^\s=]+)\s*=\s*("([^"]*)"|'([^']*)')/g;
      let a: RegExpExecArray | null;
      const rest = body.slice(m[1].length);
      while ((a = attrRe.exec(rest))) el.attrs[a[1]] = decodeEntities(a[3] ?? a[4] ?? "");
      top().children.push(el);
      if (!selfClosing) stack.push(el);
      i = j + 1;
    }
  }
  if (stack.length !== 1) throw new XmlError(`Unclosed <${top().name}>`);
  return root;
}

export const xmlChild = (el: XmlElement | undefined, name: string) => el?.children.find((c) => c.name === name);
export const xmlChildren = (el: XmlElement | undefined, name: string) => el?.children.filter((c) => c.name === name) ?? [];
export const xmlText = (el: XmlElement | undefined, name: string) => xmlChild(el, name)?.text ?? "";
